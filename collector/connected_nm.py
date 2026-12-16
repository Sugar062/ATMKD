"""User-session NetworkManager worker. Input is read only from an anonymous pipe."""
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
from uuid import uuid4

NM = "org.freedesktop.NetworkManager"
ROOT = "/org/freedesktop/NetworkManager"
DEVICE = NM + ".Device"
WIFI = DEVICE + ".Wireless"
AP = NM + ".AccessPoint"
ACTIVE = NM + ".Connection.Active"
SETTINGS = NM + ".Settings.Connection"
SUPPLICANT = "fi.w1.wpa_supplicant1"
CHECK_TYPES = ("client_isolation", "guest_isolation", "segmentation", "management_exposure")
CHECK_POLICIES = ("allowed", "blocked", "unknown")
OPTIONS = {"persist": ("s", "volatile"), "bind-activation": ("s", "dbus-client")}


class Unavailable(Exception):
    """Only fixed outcome codes leave the worker."""


def endpoint(address, port):
    target = ipaddress.ip_address(address)
    if (target.is_loopback or target.is_unspecified or target.is_multicast or target.is_link_local
            or getattr(target, "ipv4_mapped", None) or getattr(target, "scope_id", None)
            or str(target) == "255.255.255.255" or type(port) is not int or not 1 <= port <= 65535):
        raise ValueError("Enter a unicast, non-link-local IP address and a TCP port from 1 to 65535.")
    return target


def security_method(ap):
    wpa, rsn = ap["WpaFlags"], ap["RsnFlags"]
    if (wpa | rsn) & (512 | 8192):
        raise Unavailable("unsupported_security")
    if rsn & 1024:
        return "sae"
    if (wpa | rsn) & 256:
        return "wpa-psk"
    if not (ap["Flags"] & 1 or wpa or rsn):
        return "open"
    raise Unavailable("unsupported_security")


def profile_settings(interface, ssid, bssid, security, secret, table, priority):
    record = {
        "connection": {"id": ("s", "Secure Wave Connected Assessment"), "uuid": ("s", str(uuid4())),
                       "type": ("s", "802-11-wireless"), "interface-name": ("s", interface),
                       "autoconnect": ("b", False), "mdns": ("i", 0), "llmnr": ("i", 0)},
        "802-11-wireless": {"ssid": ("ay", ssid), "bssid": ("ay", bssid), "mode": ("s", "infrastructure"),
                            "assigned-mac-address": ("s", "preserve")},
        "proxy": {"method": ("i", 0)},
    }
    if security != "open":
        if not secret:
            raise Unavailable("authentication_unconfirmed")
        record["802-11-wireless-security"] = {
            # NOT_SAVED asks session agents for a new secret and can replace the
            # caller's credential. The profile itself is strictly volatile and
            # client-bound (OPTIONS), so keep this secret in NM memory only.
            "key-mgmt": ("s", security), "psk": ("s", secret), "psk-flags": ("u", 0),
            "wps-method": ("u", 1),  # Do not enroll via WPS or fetch another credential.
        }
    for version, family in ((4, socket.AF_INET), (6, socket.AF_INET6)):
        record[f"ipv{version}"] = {
            "method": ("s", "auto"), "never-default": ("b", True), "ignore-auto-dns": ("b", True),
            "ignore-auto-routes": ("b", True), "may-fail": ("b", True), "dhcp-timeout": ("i", 14),
            "dhcp-send-hostname": ("b", False), "route-table": ("u", table),
            "routing-rules": ("aa{sv}", [{"family": ("i", int(family)), "table": ("u", table),
                                           "priority": ("u", priority), "oifname": ("s", interface)}]),
        }
    return record


class NetworkManager:
    def __init__(self):
        from gi.repository import Gio, GLib
        self.gio, self.variant = Gio, GLib.Variant
        self.bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)

    def call(self, path, interface, method, signature=None, args=(), service=NM):
        params = self.variant(signature, args) if signature else None
        flags = self.gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION if method == "AddAndActivateConnection2" else self.gio.DBusCallFlags.NONE
        return self.bus.call_sync(service, path, interface, method, params, None, flags,
                                  8000 if method == "AddAndActivateConnection2" else 2000, None).unpack()

    def properties(self, path, interface, service=NM):
        return self.call(path, "org.freedesktop.DBus.Properties", "GetAll", "(s)", (interface,), service)[0]

    def activate(self, profile, device, ap):
        def variants(mapping):
            return {key: self.variant(signature, [variants(rule) for rule in value] if signature == "aa{sv}" else value)
                    for key, (signature, value) in mapping.items()}
        self.session_device = device
        return self.call(ROOT, NM, "AddAndActivateConnection2", "(a{sa{sv}}ooa{sv})",
                         ({key: variants(group) for key, group in profile.items()}, device, ap, variants(OPTIONS)))[:2]

    def scan_ssid(self, device, ssid):
        self.call(device, WIFI, "RequestScan", "(a{sv})", ({"ssids": self.variant("aay", [ssid])},))

    def cleanup(self, profile, activation):
        # Either method can race with automatic removal of a volatile profile.
        try:
            self.call(ROOT, NM, "DeactivateConnection", "(o)", (activation,))
        except Exception:
            pass
        try:
            self.call(profile, SETTINGS, "Delete")
        except Exception:
            pass
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            active = self.properties(ROOT, NM)["ActiveConnections"]
            profiles = self.call(ROOT + "/Settings", NM + ".Settings", "ListConnections")[0]
            if activation not in active and profile not in profiles:
                # Object removal can precede device/supplicant deactivation.
                # Do not release the USB lease while NM still owns an active AP.
                props = self.properties(self.session_device, DEVICE)
                wifi = self.properties(self.session_device, WIFI)
                if props["State"] == 30 and props["ActiveConnection"] == "/" and wifi["ActiveAccessPoint"] == "/":
                    return
            time.sleep(0.1)
        raise Unavailable("cleanup_unconfirmed")

    def verify_secret(self, profile, expected):
        # Only inspect our own volatile profile. GetSecrets does not prompt the
        # user. Never return its contents or include them in an exception/log.
        try:
            settings = self.call(profile, SETTINGS, "GetSecrets", "(s)", ("802-11-wireless-security",))[0]
            actual = settings.get("802-11-wireless-security", {}).get("psk")
            matches = isinstance(actual, str) and secrets.compare_digest(actual.encode(), expected.encode())
        except Exception:
            raise Unavailable("authentication_unconfirmed") from None
        if not matches:
            raise Unavailable("authentication_unconfirmed")

    def auth_mode(self, interface, bssid):
        try:
            path = self.call("/fi/w1/wpa_supplicant1", SUPPLICANT, "GetInterface", "(s)", (interface,), SUPPLICANT)[0]
            props = self.properties(path, SUPPLICANT + ".Interface", SUPPLICANT)
            if props["Ifname"] != interface or props["State"] != "completed":
                return None
            current = self.properties(props["CurrentBSS"], SUPPLICANT + ".BSS", SUPPLICANT)
            if bytes(current["BSSID"]).hex(":") == bssid:
                return props["CurrentAuthMode"]
        except Exception:
            pass
        return None


def usb_identity(interface, expected):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface):
        return False
    link = Path("/sys/class/net") / interface
    device = (link / "device").resolve()
    return bool(str(device) == expected and (link / "phy80211").exists()
                and any((item / "idVendor").is_file() and (item / "idProduct").is_file()
                        for item in (device, *device.parents)))


def ip_json(*args):
    result = subprocess.run(["/usr/sbin/ip", "-j", *args], capture_output=True, text=True, timeout=2, check=True)
    return json.loads(result.stdout)


def route_guard(interface, table=None):
    for family in ("-4", "-6"):
        routes = ip_json(family, "route", "show", "table", "all", "default")
        if any(route.get("dev") == interface or any(hop.get("dev") == interface for hop in route.get("nexthops", []))
               for route in routes):
            raise Unavailable("route_guard")
        if table is not None and any(str(route.get("table")) == str(table) for route in routes):
            raise Unavailable("route_guard")


def resolver_guard(bus, interface):
    configuration = bus.properties(ROOT + "/DnsManager", NM + ".DnsManager")["Configuration"]
    if any(item.get("interface") == interface and item.get("nameservers") for item in configuration):
        raise Unavailable("route_guard")


def choose_policy():
    # Pick an unused table and rule priority without modifying any other connection.
    tables, priorities = set(), set()
    for family in ("-4", "-6"):
        rules = ip_json(family, "rule", "show")
        tables.update(str(entry["table"]) for entry in rules if "table" in entry)
        priorities.update(entry["priority"] for entry in rules)
        tables.update(str(entry.get("table", 254)) for entry in ip_json(family, "route", "show", "table", "all"))
    while True:
        table = 100_000 + secrets.randbelow(100_000)
        priority = 8000 + secrets.randbelow(4000)
        if str(table) not in tables and priority not in priorities:
            return table, priority


def config_family(bus, props, version):
    config_path = props[f"Ip{version}Config"]
    dhcp_path = props[f"Dhcp{version}Config"]
    config = bus.properties(config_path, NM + f".IP{version}Config") if config_path != "/" else {}
    options = bus.properties(dhcp_path, NM + f".DHCP{version}Config").get("Options", {}) if dhcp_path != "/" else {}
    addresses = []
    for entry in config.get("AddressData", []):
        address = ipaddress.ip_interface(f'{entry["address"]}/{entry["prefix"]}')
        if address.version == version:
            addresses.append(str(address))
    dns = set()
    ipv6_dns = [socket.inet_ntop(socket.AF_INET6, bytes(value)) for value in config.get("Nameservers", [])
                if version == 6 and isinstance(value, (bytes, list)) and len(value) == 16]
    for value in [*ipv6_dns, *(entry.get("address", "") for entry in config.get("NameserverData", [])),
                  *str(options.get("domain_name_servers", options.get("dhcp6_name_servers", ""))).split()]:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.version == version:
            dns.add(str(address))
    def address_of_family(value):
        try:
            address = ipaddress.ip_address(value)
            return str(address) if address.version == version and not address.is_unspecified else None
        except ValueError:
            return None

    gateway = address_of_family(config.get("Gateway") or str(options.get("routers", "")).split(" ")[0])
    server = address_of_family(options.get("dhcp_server_identifier", ""))
    lease = str(options.get("dhcp_lease_time", ""))
    routes = []
    for entry in config.get("RouteData", []):
        prefix = ipaddress.ip_network(f'{entry["dest"]}/{entry["prefix"]}', strict=False)
        if prefix.version == version:
            metric = entry.get("metric")
            routes.append({"destination": str(prefix), "next_hop": address_of_family(entry.get("next-hop", "")),
                           "metric": metric if type(metric) is int and metric >= 0 else None})
    return {"addresses": addresses[:32], "dns_servers": sorted(dns)[:16], "gateway": gateway,
            "routes": routes[:64], "dhcp": "observed" if options else "unknown",
            "dhcp_server": server, "lease_seconds": int(lease) if re.fullmatch(r"[0-9]{1,10}", lease) else None,
            "portal_advertised": bool(options.get("captive_portal") or options.get("dhcp6_captive_portal"))}


def probe(interface, table, addresses, target, port):
    family = "-4" if target.version == 4 else "-6"
    source = next((ip for value in addresses if (ip := ipaddress.ip_interface(value)).version == target.version
                   and target in ip.network and target != ip.ip and not ip.ip.is_link_local
                   and (ip.version != 4 or ip.network.prefixlen >= 31
                        or target not in {ip.network.network_address, ip.network.broadcast_address})), None)
    if source is None:
        return "not_assessed"
    try:
        (route,) = ip_json(family, "route", "get", str(target), "from", str(source.ip), "oif", interface)
        # Mark a check unassessed whenever the table, interface or on-link route cannot be confirmed.
        if (route.get("dev") != interface or str(route.get("table")) != str(table) or route.get("gateway")
                or route.get("type", "unicast") != "unicast"):
            return "not_assessed"
        with socket.socket(socket.AF_INET if target.version == 4 else socket.AF_INET6, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
            client.bind((str(source.ip), 0))
            try:
                client.connect((str(target), port))
            except TimeoutError:
                return "no_response"
            except OSError as error:
                return "refused" if error.errno == errno.ECONNREFUSED else "not_assessed"
        return "reachable"
    except (OSError, ValueError, subprocess.SubprocessError):
        return "not_assessed"


def failed(outcome):
    return {"status": "incomplete", "outcome": outcome, "link": None, "network": None, "checks": []}


def wait_for_link(bus, device, activation, interface, target, cancelled, sleep=time.sleep, clock=time.monotonic):
    deadline = clock() + 25
    verified = None
    last_state = None
    while clock() < deadline:
        if cancelled():
            raise InterruptedError
        props = bus.properties(device, DEVICE)
        state, reason = props["StateReason"]
        last_state = state
        if props["ActiveConnection"] not in (activation, "/") or props["Interface"] != interface:
            raise Unavailable("adapter_changed")
        if state == 120 or (verified and state < 70):
            outcome = {5: "ip_configuration_unconfirmed", 6: "ip_configuration_unconfirmed",
                       7: "authentication_unconfirmed", 8: "authentication_unconfirmed",
                       11: "authentication_unconfirmed", 53: "ap_unavailable"}.get(reason, "activation_failed")
            if verified and outcome == "ip_configuration_unconfirmed":
                return verified, False
            raise Unavailable(outcome)
        if 70 <= state <= 100 and props["ActiveConnection"] == activation:
            active = bus.properties(activation, ACTIVE)
            if active["Devices"] != [device]:
                raise Unavailable("adapter_changed")
            if active.get("Default") or active.get("Default6"):
                raise Unavailable("route_guard")
            access_point = bus.properties(device, WIFI)["ActiveAccessPoint"]
            if access_point == "/":
                raise Unavailable("ap_unavailable")
            ap = bus.properties(access_point, AP)
            if ap["HwAddress"].lower() != target["bssid"] or ap["Frequency"] != target["frequency"]:
                raise Unavailable("bssid_or_channel_mismatch")
            verified = props
            if state == 100 and active["State"] == 2:
                return props, True
        sleep(0.25)
    if verified is not None:
        return verified, False
    if last_state == 60:  # NM_DEVICE_STATE_NEED_AUTH, still pending at timeout
        raise Unavailable("authentication_unconfirmed")
    raise Unavailable("ap_unavailable")


def find_access_point(bus, device, target, cancelled, sleep=time.sleep, clock=time.monotonic):
    # Mode switches can empty NetworkManager's AP cache. If needed, request one
    # scan restricted to the selected SSID, then still require the exact BSSID.
    def current():
        for path in bus.call(device, WIFI, "GetAllAccessPoints")[0]:
            ap = bus.properties(path, AP)
            age = time.clock_gettime(time.CLOCK_BOOTTIME) - ap.get("LastSeen", -1)
            if ap["HwAddress"].lower() == target["bssid"] and ap["Frequency"] == target["frequency"] and 0 <= age < 15:
                return path, ap
        return None

    if cancelled():
        raise InterruptedError
    if match := current():
        return match
    try:
        bus.scan_ssid(device, target["ssid"].encode("utf-8"))
    except Exception:
        raise Unavailable("ap_unavailable") from None
    deadline = clock() + 7
    while clock() < deadline:
        if cancelled():
            raise InterruptedError
        if match := current():
            return match
        sleep(0.25)
    raise Unavailable("ap_unavailable")


def collect(bus, request, cancelled):
    interface = request["interface"]
    target = request["target"]
    checks = request["checks"]
    if (len(checks) > len(CHECK_TYPES) or len({item["kind"] for item in checks}) != len(checks)
            or any(item["kind"] not in CHECK_TYPES or item["expected"] not in CHECK_POLICIES for item in checks)):
        raise Unavailable("invalid_scope")
    destinations = [endpoint(item["address"], item["port"]) for item in checks]
    if not 1 <= len(target["ssid"].encode("utf-8")) <= 32:
        raise Unavailable("unsupported_security")
    if not usb_identity(interface, request["device_path"]):
        raise Unavailable("adapter_changed")
    device, = bus.call(ROOT, NM, "GetDeviceByIpIface", "(s)", (interface,))
    props = bus.properties(device, DEVICE)
    if (props["DeviceType"] != 2 or props["Interface"] != interface or not props["Managed"]
            or props["State"] != 30 or props["ActiveConnection"] != "/"):
        raise Unavailable("usb_not_idle")
    route_guard(interface)
    resolver_guard(bus, interface)
    access_point, ap = find_access_point(bus, device, target, cancelled)
    if ap["Mode"] != 2 or bytes(ap["Ssid"]) != target["ssid"].encode("utf-8") or not ap["Ssid"]:
        raise Unavailable("unsupported_security")
    method = security_method(ap)
    requires_secret = method != "open"
    expected_methods = target.get("methods")
    if requires_secret != bool(request.get("secret")) or (expected_methods and method not in expected_methods):
        raise Unavailable("security_changed")
    table, priority = choose_policy()
    credential = request.pop("secret", "")
    profile_data = profile_settings(interface, ap["Ssid"], bytes.fromhex(target["bssid"].replace(":", "")),
                                    method, credential, table, priority)
    profile = activation = None
    try:
        if cancelled():
            raise InterruptedError
        props = bus.properties(device, DEVICE)
        if (props["State"] != 30 or props["ActiveConnection"] != "/"
                or not usb_identity(interface, request["device_path"])):
            raise Unavailable("usb_not_idle")
        try:
            profile, activation = bus.activate(profile_data, device, access_point)
        finally:
            profile_data.pop("802-11-wireless-security", None)
        if requires_secret:
            bus.verify_secret(profile, credential)
        props, completed = wait_for_link(bus, device, activation, interface, target, cancelled)
        route_guard(interface, table)
        resolver_guard(bus, interface)
        mode = bus.auth_mode(interface, target["bssid"])
        protocol, akm = {
            "WPA2-PSK": ("RSN", "PSK"), "WPA-PSK": ("WPA", "PSK"),
            "WPA2-PSK-SHA256": ("RSN", "PSK-SHA256"), "FT-PSK": ("RSN", "FT-PSK"),
            "SAE": ("RSN", "SAE"), "FT-SAE": ("RSN", "FT-SAE"), "OPEN": ("Open", None),
        }.get(mode, (None, None))
        network = {"ipv4": config_family(bus, props, 4), "ipv6": config_family(bus, props, 6)}
        results = []
        for item, destination in zip(checks, destinations):
            if cancelled():
                raise InterruptedError
            _, active = wait_for_link(bus, device, activation, interface, target, cancelled)
            route_guard(interface, table)
            seen = "not_assessed"
            if (completed and active and (item["expected"] != "unknown" or item["kind"] == "management_exposure")
                    and usb_identity(interface, request["device_path"])):
                seen = probe(interface, table, network[f"ipv{destination.version}"]["addresses"], destination, item["port"])
            results.append({**item, "observed": seen})
        if cancelled():
            raise InterruptedError
        # Recheck after the final sample before declaring the observed connection.
        _, stable = wait_for_link(bus, device, activation, interface, target, cancelled) if completed else (None, False)
        route_guard(interface, table)
        resolver_guard(bus, interface)
        has_address = any(not ipaddress.ip_interface(value).ip.is_link_local
                          for family in network.values() for value in family["addresses"])
        complete = completed and stable and has_address
        if requires_secret:
            bus.verify_secret(profile, credential)
        return {"status": "completed" if complete else "incomplete",
                "outcome": "verified" if complete else "ip_configuration_unconfirmed",
                "link": {"bssid": target["bssid"], "protocol": protocol, "akm": akm,
                         "cipher": None, "pmf": None, "stability": "held_during_sample" if stable else "unknown"},
                "network": network, "checks": results}
    finally:
        credential = ""
        if profile and activation:
            try:
                bus.cleanup(profile, activation)
            except Exception:
                if not cancelled():
                    raise Unavailable("cleanup_unconfirmed") from None


def main():
    cancelled = False
    parent = os.getppid()

    def stop(signum, frame):
        nonlocal cancelled
        cancelled = True

    signal.signal(signal.SIGTERM, stop)
    try:
        request = json.load(sys.stdin)
        try:
            bus = NetworkManager()
        except Exception:
            raise Unavailable("worker_unavailable") from None
        outcome = collect(bus, request, lambda: cancelled or os.getppid() != parent)
    except InterruptedError:
        outcome = failed("cancelled")
    except Unavailable as error:
        outcome = failed(error.args[0])
    except Exception:
        outcome = failed("activation_failed")
    print(json.dumps(outcome, allow_nan=False))


if __name__ == "__main__":
    main()
