"""Variant-local checks describing advertised evidence without rating risk."""

CIPHERS = ("pairwise_ciphers", "group_cipher", "group_management_cipher",
           "wpa_pairwise_ciphers", "wpa_group_cipher")
AKMS = ("akm_suites", "wpa_akm_suites")
PMF = ("pmf_capable", "pmf_required")
FAMILIES = {
    "protocol": ("security_protocol", "privacy", "rsn_version", "wpa_version"),
    "cipher": CIPHERS, "akm": AKMS, "pmf": PMF,
    "wps": ("wps_advertisement", "wps_selected_registrar", "wps_ap_setup_locked"),
}
KNOWLEDGE = {
    "protocol": {"wifi.protocol", "wifi.rsn", "wifi.open", "wifi.wep", "wifi.wpa",
                 "wifi.wpa2_personal", "wifi.wpa2_enterprise", "wifi.wpa3_personal",
                 "wifi.wpa3_enterprise", "wifi.transition", "wifi.owe"},
    "cipher": {"wifi.cipher", "wifi.wep", "wifi.wpa"},
    "akm": {"wifi.akm", "wifi.psk", "wifi.sae", "wifi.transition", "wifi.owe",
            "wifi.wpa2_personal", "wifi.wpa2_enterprise", "wifi.wpa3_personal", "wifi.wpa3_enterprise"},
    "pmf": {"wifi.pmf", "wifi.transition"}, "wps": {"wifi.wps"},
}


def known(features, field):
    feature = features.get(field, {})
    return feature.get("value") if feature.get("status") == "known" else None


def selectors(features, fields):
    return {item["name"] for field in fields for item in (known(features, field) or [])
            if isinstance(item, dict) and isinstance(item.get("name"), str)}


def profiles(features):
    """Return candidates based on advertised selectors, without assigning certification."""
    akm = selectors(features, ("akm_suites",))
    cipher = selectors(features, CIPHERS)
    rsn = known(features, "rsn_version") == 1
    wpa = known(features, "wpa_version") == 1
    candidates = set()
    if wpa:
        candidates.add("wifi.wpa")
    if cipher & {"WEP40", "WEP104"}:
        candidates.add("wifi.wep")
    if not rsn and not wpa and known(features, "privacy") is False:
        candidates.add("wifi.open")
    if rsn:
        if akm & {"SAE", "FT-SAE", "SAE-extended", "FT-SAE-extended"}:
            candidates.add("wifi.transition" if akm & {"PSK", "FT-PSK", "PSK-SHA256"}
                           else "wifi.wpa3_personal")
        elif akm & {"PSK", "FT-PSK", "PSK-SHA256"}:
            candidates.add("wifi.wpa2_personal")
        if akm & {"802.1X", "FT-802.1X", "802.1X-SHA256"}:
            candidates.add("wifi.wpa2_enterprise")
        if akm & {"802.1X-SHA256", "Suite-B", "Suite-B-192"}:
            candidates.add("wifi.wpa3_enterprise")
        if "OWE" in akm:
            candidates.add("wifi.owe")
    return sorted(candidates)


def technical_rules(compact):
    checks = []
    for variant in compact.get("advertised_security", []):
        evidence_id = variant["evidence_id"]
        features = variant["features"]

        def emit(rule, kind, status, fields, condition, **extra):
            checks.append(dict(rule_id=rule, kind=kind, status=status, fields=list(fields),
                               applicability=condition, evidence_refs=[evidence_id], **extra))

        for category, fields in FAMILIES.items():
            decoded = [field for field in fields if known(features, field) is not None]
            emit(f"observe.{category}", "observation", "observed" if decoded else "unknown", fields,
                 "Decoded fields in this advertisement variant", observed_fields=decoded)
        candidates = profiles(features)
        emit("profile.candidates", "observation", "observed" if candidates else "unknown",
             ("akm_suites", "rsn_version", "wpa_version", "privacy"),
             "Advertised compatibility indicators only", candidates=candidates)
        capable, required = (known(features, field) for field in PMF)
        if "wifi.transition" in candidates:
            status = "unknown"
            if type(capable) is bool and type(required) is bool and (capable or not required):
                status = "matches" if capable and not required else "differs"
            emit("pmf.personal_transition_base_bits", "conformance", status, PMF,
                 "Conditional comparison to WPA3-Personal Transition base RSNE bits. "
                 "RSN Override, certification, band-specific compliance and negotiation are not established.",
                 knowledge_refs=["wifi.transition", "wifi.pmf"])
        if ("wifi.wpa2_personal" in candidates and type(capable) is bool and type(required) is bool
                and (capable or not required)):
            emit("pmf.wpa2_hardening", "hardening", "consider" if not required else "observed", PMF,
                 "Evaluate PMF compatibility before changing configuration", knowledge_refs=["wifi.pmf"])
        if any("unknown" in selectors(features, fields) for fields in (CIPHERS, AKMS)):
            emit("selector.unrecognized", "observation", "unknown", CIPHERS + AKMS,
                 "An unrecognized selector cannot establish a recognized suite")
    for conflict in compact.get("conflicting_evidence", []):
        checks.append(dict(rule_id="evidence.variant_conflict", kind="observation",
                           status="conflicting", fields=[conflict["field"]],
                           applicability="Observed variants report different decoded values",
                           evidence_refs=conflict["variant_refs"]))
    return checks
