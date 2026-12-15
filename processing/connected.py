"""Privacy projection and vocabulary for the Connected Assessment contract."""
import ipaddress

VERSION = "1.3.0"
CONNECTED_ONLY_VERSION = "1.4.0"
PASSIVE_UNAVAILABLE = "Passive capture is unavailable. No advertisements, frame observations or packet capture support this Assessment."
OUTCOMES = (
    "verified", "authentication_unconfirmed", "ap_unavailable", "bssid_or_channel_mismatch",
    "unsupported_security", "security_changed", "ip_configuration_unconfirmed", "usb_not_idle", "adapter_changed",
    "route_guard", "cleanup_unconfirmed", "activation_failed", "worker_unavailable", "worker_timeout",
    "invalid_scope", "cancelled",
)
LIMITATIONS = (
    "Connected evidence applies only to the verified USB connection and the sample window.",
    "Connection failure does not establish a network vulnerability or prove a password is wrong.",
    "DHCP and DNS metadata describe configuration, not their authenticity or security.",
    "An authorized TCP observation applies only to its test endpoint and does not establish a vulnerability.",
    "A timeout or refusal cannot establish network isolation or policy enforcement.",
    "Captive portal metadata indicates an advertisement, not successful portal or Internet access.",
)
CHECK_TOPICS = {"client_isolation": "network.client_isolation", "guest_isolation": "network.guest_isolation",
                "segmentation": "network.segmentation", "management_exposure": "network.management_exposure"}


def connected_evidence(raw):
    outcome = raw["outcome"]
    summary = {"status": raw["status"], "outcome": outcome, "connected_security": None,
               "network_configuration": None, "verification": []}
    local = {}
    if link := raw["link"]:
        local["connected_bssid"] = link["bssid"]
        summary["connected_security"] = {
            "evidence_id": "connected-link", "source": "local_connection", "bssid_verified": True,
            "authentication": "accepted_for_sample", "protocol": link["protocol"], "akm": link["akm"],
            "cipher": link["cipher"], "pmf": link["pmf"], "stability": link["stability"],
        }
    if network := raw["network"]:
        local["interface_configuration"] = network
        config = {"evidence_id": "connected-network", "source": "operating_system_metadata"}
        for name in ("ipv4", "ipv6"):
            family = network[name]
            config[name] = {
                "prefix_lengths": sorted({ipaddress.ip_interface(ip).network.prefixlen for ip in family["addresses"]}),
                "dhcp": family["dhcp"], "dns_count": len(family["dns_servers"]) or None,
                "gateway": "observed" if family["gateway"] else "unknown",
                "route_count": len(family["routes"]),
            }
        config["captive_portal"] = (
            "advertised" if any(item["portal_advertised"] for item in network.values()) else "unknown"
        )
        summary["network_configuration"] = config
    for check in raw["checks"]:
        kind = check["kind"]
        reference = f"connected-{kind}"
        local.setdefault("verification_targets", []).append(
            {"evidence_id": reference, "address": check["address"], "port": check["port"]}
        )
        summary["verification"].append({
            "evidence_id": reference, "source": "authorized_verification",
            "kind": kind, "expected_source": "user_provided", "expected_access": check["expected"],
            "observed": check["observed"],
        })
    return {"projection": summary, "local": local}


def validate_connected(connected):
    link, network = connected["connected_security"], connected["network_configuration"]
    if (network is not None and link is None or connected["verification"] and network is None
            or (connected["status"] == "completed") != (connected["outcome"] == "verified")
            or connected["status"] == "completed" and (link is None or network is None)
            or link is not None and connected["outcome"] not in {"verified", "ip_configuration_unconfirmed"}):
        raise ValueError("Connected evidence contradicts the connection outcome")
    refs = []
    for check in connected["verification"]:
        reference = f'connected-{check["kind"]}'
        if check["evidence_id"] != reference or reference in refs:
            raise ValueError("Invalid or repeated connected verification reference")
        refs.append(reference)


def observations(connected):
    """Connect typed fields to the Knowledge IDs that can ground their interpretation."""
    observed = {}
    if link := connected["connected_security"]:
        observed[link["evidence_id"]] = {
            key: (link[key], "wifi.negotiated_connection") for key in
            ("bssid_verified", "authentication", "protocol", "akm", "cipher", "pmf", "stability")
            if link[key] is not None and link[key] != "unknown"
        }
    if network := connected["network_configuration"]:
        fields = {}
        for version in ("ipv4", "ipv6"):
            data = network[version]
            for field, topic in (
                ("prefix_lengths", "network.ipv6" if version == "ipv6" else "evidence.connected_limits"),
                ("dhcp", "network.dhcp"), ("dns_count", "network.dns"),
                ("gateway", "evidence.connected_limits"), ("route_count", "evidence.connected_limits"),
            ):
                value = data[field]
                if value not in (None, "unknown", [], 0):
                    fields[f"{version}.{field}"] = (value, topic)
        if network["captive_portal"] == "advertised":
            fields["captive_portal"] = ("advertised", "network.captive_portal")
        observed[network["evidence_id"]] = fields
    for check in connected["verification"]:
        if check["observed"] != "not_assessed":
            observed[check["evidence_id"]] = {
                "observed": (check["observed"], CHECK_TOPICS[check["kind"]]),
            }
    return observed
