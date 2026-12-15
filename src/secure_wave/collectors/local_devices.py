"""Local inventory only. Consent, BSSID and interface subnet must be explicit."""
from __future__ import annotations

import ipaddress
import json
import platform
import uuid
import xml.etree.ElementTree as ET

from secure_wave.infrastructure.processes import execute, tool_path
from secure_wave.domain.models import timestamp
from core.vendor_lookup import lookup_vendor


def _inventory(rows, interface):
    observed = timestamp()
    for row in rows:
        row.update(interface=interface, hostname=row.get("hostname", "Unknown"),
                   vendor=lookup_vendor(row.get("mac")), first_seen=observed, last_seen=observed)
    return rows


def connected_context() -> dict:
    if platform.system() != "Windows":
        raise RuntimeError("Local device inventory currently supports Windows only; Linux Wi-Fi scanning and passive Capture Evidence remain available.")
    from secure_wave.collectors.native_wifi import current_connection
    connection = current_connection()
    if not connection:
        raise ValueError("No currently connected Native Wi-Fi interface")
    # A fixed script reads local configuration; it sends no discovery packets.
    script = "Get-NetIPConfiguration | ForEach-Object { [PSCustomObject]@{ Guid=$_.NetAdapter.InterfaceGuid.ToString(); Name=$_.NetAdapter.Name; IPv4=@($_.IPv4Address | ForEach-Object { [PSCustomObject]@{ Address=$_.IPAddress; Prefix=$_.PrefixLength } }) } } | ConvertTo-Json -Depth 5 -Compress"
    data = json.loads(execute(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], timeout=15))
    rows = data if isinstance(data, list) else [data]
    guid = str(uuid.UUID(bytes_le=bytes.fromhex(connection["interface_id"])))
    for row in rows:
        if str(row["Guid"]).strip("{}").lower() != guid:
            continue
        for item in row["IPv4"]:
            address = ipaddress.IPv4Address(item["Address"])
            if address.is_private and not address.is_link_local:
                prefix = int(item["Prefix"])
                network = ipaddress.IPv4Network(f"{address}/{prefix}", strict=False)
                return {**connection, "interface": row["Name"], "local_address": str(address), "subnet": str(network)}
    raise ValueError("Connected Wi-Fi IPv4 configuration could not be verified")


def validate_scope(target_bssid: str, connected_bssid: str | None, subnet: str,
                   local_address: str, authorized: bool) -> str:
    if not authorized:
        raise PermissionError("Confirm permission before discovering local devices.")
    if not connected_bssid or target_bssid.upper() != connected_bssid.upper():
        raise ValueError("Selected BSSID must match the currently connected Wi-Fi BSSID.")
    network = ipaddress.IPv4Network(subnet, strict=False)
    address = ipaddress.IPv4Address(local_address)
    if not network.is_private or address not in network or network.num_addresses > 256:
        raise ValueError("Use the connected interface's private IPv4 subnet, at most 256 addresses.")
    return str(network)


def discover_devices(*, target_bssid: str, connected_bssid: str | None, subnet: str,
                     local_address: str, authorized: bool, interface: str,
                     method: str = "scapy", services: bool = False) -> list[dict]:
    subnet = validate_scope(target_bssid, connected_bssid, subnet, local_address, authorized)
    current = connected_context()
    if (current["bssid"], current["interface"], current["subnet"], current["local_address"]) != (connected_bssid, interface, subnet, local_address):
        raise ValueError("Connection changed; refresh and reconfirm discovery scope")
    if not interface:
        raise ValueError("Select the connected interface explicitly.")
    if method == "nmap":
        path = tool_path("nmap")
        if not path:
            raise RuntimeError("Nmap is not installed; Wi-Fi assessment remains available.")
        flags = ["-sT", "--top-ports", "20", "--version-light", "-sV"] if services else ["-sn"]
        xml = execute([path, "-n", *flags, "--max-retries", "1", "--host-timeout", "5s", "-oX", "-", subnet], timeout=60)
        tree = ET.fromstring(xml)
        rows = []
        for host in tree.findall("host"):
            if host.find("status") is None or host.find("status").get("state") != "up":
                continue
            addresses = {a.get("addrtype"): a.get("addr") for a in host.findall("address")}
            ports = [{"port": p.get("portid"), "protocol": p.get("protocol")}
                     for p in host.findall("ports/port") if p.find("state") is not None and p.find("state").get("state") == "open"]
            rows.append({"ip": addresses.get("ipv4"), "mac": addresses.get("mac"),
                         "method": "Nmap", "ports": ports, "status": "unrecognized"})
        return _inventory(rows, interface)
    if method != "scapy":
        raise ValueError("Unknown discovery method")
    try:
        from scapy.all import ARP, Ether, srp
        answers, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
                         iface=interface, timeout=3, verbose=False)
    except (ImportError, OSError, RuntimeError) as exc:
        raise RuntimeError("Scapy/Npcap unavailable or insufficient permission; use another available function.") from exc
    return _inventory([{"ip": reply.psrc, "mac": reply.hwsrc.upper(), "method": "Scapy ARP",
             "status": "unrecognized"} for _, reply in answers], interface)
