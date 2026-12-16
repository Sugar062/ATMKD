"""Linux discovery and preliminary NetworkManager observations; no risk scoring."""
from __future__ import annotations

import re
import time
from pathlib import Path

from collector.reader import execute, tool
from collector.usb_session import exclusive_usb


def normalize_frequency_mhz(value):
    """Return whole MHz for the monitor helper without rounding off-channel values."""
    match = re.fullmatch(r"([0-9]+)(?:\.0+)?", str(value))
    if not match or (frequency := int(match[1])) <= 0:
        raise ValueError("Expected a positive whole-MHz frequency")
    return frequency


def interfaces(output):
    result = []
    phy = None
    for line in output.splitlines():
        if match := re.match(r"phy#(\d+)", line.strip()):
            phy = "phy" + match[1]
        elif phy is not None and (match := re.fullmatch(r"Interface (\S+)", line.strip())):
            result.append({"id": match[1], "phy": phy})
        elif result and (match := re.match(r"(addr|type) (\S+)", line.strip())):
            result[-1][{"addr": "mac", "type": "mode"}[match[1]]] = match[2]
    return result


def phy_info(output):
    channels = []
    modes = []
    in_modes = False
    for line in output.splitlines():
        text = line.strip()
        if text == "Supported interface modes:":
            in_modes = True
        elif in_modes:
            if text.startswith("* "):
                modes.append(text[2:])
            else:
                in_modes = False
        match = re.fullmatch(r"\* ([0-9]+(?:\.[0-9]+)?) MHz \[(\d+)\](.*)", text)
        if match and "disabled" not in match[3].lower():
            try:
                frequency = normalize_frequency_mhz(match[1])
            except ValueError:
                continue
            channels.append({"frequency_mhz": frequency, "channel": int(match[2]),
                             "restrictions": match[3].strip()})
    from collector.normalization import band
    return {"monitor_supported": "monitor" in modes, "channels": channels,
            "bands": sorted({band(c["frequency_mhz"]) for c in channels} - {None})}


def read_text(path):
    return path.read_text(encoding="utf-8").strip() if path.is_file() else "Unknown"


def adapter_details(item, root=Path("/sys/class/net")):
    path = root / item["id"]
    device = (path / "device").resolve()
    usb = next((p for p in (device, *device.parents) if (p / "idVendor").is_file()), None)
    driver = (device / "driver").resolve().name if (device / "driver").exists() else "Unknown"
    vendor = read_text(usb / "manufacturer") if usb else read_text(device / "vendor")
    name = read_text(usb / "product") if usb else driver
    return {**item, "description": name, "bus": "USB" if usb else "Internal",
            "vendor": vendor, "driver": driver, "state": read_text(path / "operstate"),
            "usb_id": (read_text(usb / "idVendor") + ":" + read_text(usb / "idProduct")) if usb else None,
            "device_path": str(device)}


def discover_adapters(cancel=None):
    adapters = interfaces(execute([tool("iw"), "dev"], cancel))
    result = []
    for item in adapters:
        details = adapter_details(item)
        details.update(phy_info(execute([tool("iw"), "phy", item["phy"], "info"], cancel)))
        result.append(details)
    return result


def split_nmcli(line):
    fields, value, escaped = [], "", False
    for char in line:
        if escaped:
            value += char
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append(value)
            value = ""
        else:
            value += char
    if escaped:
        value += "\\"
    return fields + [value]


def parse_scan(output, interface):
    from secure_wave.domain.models import AccessPoint, ScanResult
    from collector.normalization import band
    aps = {}
    for line in output.splitlines():
        if not line:
            continue
        parts = split_nmcli(line)
        if len(parts) != 8:
            raise ValueError("Unexpected nmcli fields; cannot safely parse scan")
        ssid, bssid, channel, frequency, signal, security, wpa, rsn = parts
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", bssid):
            raise ValueError("Invalid BSSID in nmcli scan")
        frequency = normalize_frequency_mhz(frequency.split()[0]) if frequency and frequency != "--" else None
        flags = (wpa + " " + rsn).lower()
        auth_summary = flags + " " + security.lower()
        enterprise = any(marker in auth_summary for marker in ("802.1x", "802_1x", "eap", "enterprise"))
        personal = [method for flag, method in (("psk", "wpa-psk"), ("sae", "sae")) if flag in flags]
        if security in {"", "--"} and not flags.strip(" -"):
            hint, methods = "open", ["open"]
        elif personal and not enterprise:
            hint, methods = "personal", personal
        else:
            hint, methods = "unsupported", []
        ap = AccessPoint(ssid, bssid.lower(), interface, "nmcli",
                         security={"protocol": security or "Unknown"},
                         metadata={"channel": int(channel) if channel.isdigit() else None,
                                   "connected_security_hint": hint,
                                   "connected_methods": methods,
                                   "frequency_mhz": frequency, "band": band(frequency),
                                   "signal_percent": int(signal) if signal.isdigit() else None,
                                   "authentication_summary": f"WPA flags: {wpa or 'Unknown'}; RSN flags: {rsn or 'Unknown'}",
                                   "encryption_summary": "Unknown (inspect WPA/RSN flags in details)"},
                         warnings=["Preliminary scan summary; verify security suites in captured advertisements."])
        aps[ap.bssid] = ap
    return ScanResult(access_points=list(aps.values()), source_tool="nmcli", freshness="rescan requested",
                      warnings=["Scan summaries are not security assessments or frame evidence."])


_recent_targets={}

def recent_target(adapter,bssid,max_age=10):
    cached=_recent_targets.get(adapter['id'])
    if cached is None: return None
    observed,identity,targets=cached
    if time.monotonic()-observed>max_age: return None
    if identity!=tuple(adapter.get(k) for k in ('device_path','phy','mac')): return None
    metadata=targets.get(bssid.lower())
    return dict(metadata) if metadata else None


def scan(interface, cancel=None):
    adapters = discover_adapters(cancel)
    if interface not in {a["id"] for a in adapters}:
        raise ValueError("Select an available Wi-Fi adapter explicitly")
    # Scans can retune the radio. Use the same lease as capture/Connected,
    # including standalone scans from a second window or process.
    with exclusive_usb(interface):
        output = execute([tool("nmcli"), "--terse", "--escape", "yes", "--fields",
                          "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS", "device", "wifi", "list",
                          "ifname", interface, "--rescan", "yes"], cancel, timeout=45)
        result = parse_scan(output, interface)
        result.interfaces = adapters
        selected=next(a for a in adapters if a['id']==interface)
        _recent_targets[interface]=(time.monotonic(),tuple(selected.get(k) for k in ('device_path','phy','mac')),
                                    {a.bssid.lower():dict(a.metadata) for a in result.access_points})
        return result
