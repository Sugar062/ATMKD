"""Locale-aware fallback. Unsupported labels remain unknown, never Open."""
from __future__ import annotations

import re

from secure_wave.domain.models import AccessPoint, ScanResult
from secure_wave.infrastructure.processes import execute

LABELS = {
    "authentication": {"authentication", "authentifizierung", "autenticación", "authentification", "autenticação"},
    "encryption": {"encryption", "verschlüsselung", "cifrado", "chiffrement", "criptografia"},
    "signal": {"signal", "señal", "sinal"},
    "channel": {"channel", "kanal", "canal"},
    "radio": {"radio type", "funktyp", "tipo de radio", "type de radio"},
    "band": {"band", "bande", "banda", "frequenzband"},
}


def normalize_security(auth: str, cipher: str) -> dict:
    a, c = auth.upper().strip(), cipher.upper().strip()
    result = {}
    if "WPA3" in a and "WPA2" in a:
        result["protocol"] = "WPA2/WPA3-Transition"
    elif "WPA3" in a and ("PERSONAL" in a or "SAE" in a):
        result["protocol"] = "WPA3-Personal"
    elif "WPA2" in a:
        result["protocol"] = "WPA2-Enterprise" if "ENTERPRISE" in a else "WPA2-Personal" if "PERSONAL" in a or "PSK" in a else "UNKNOWN"
    elif "WPA" in a and "WPA3" not in a:
        result["protocol"] = "WPA1"
    elif "OWE" in a:
        result["protocol"] = "OWE"
    elif a in {"OPEN", "OFFEN", "OUVERT", "ABIERTA", "ABERTA"} and c in {"NONE", "KEINE", "AUCUN", "NINGUNO", "NENHUMA"}:
        result["protocol"] = "Open"
    if "WEP" in c or "WEP" in a:
        result["protocol"] = "WEP"
    if c in {"CCMP", "TKIP", "WEP", "GCMP", "AES"}:
        result["cipher_summary"] = c
    elif result.get("protocol") == "Open":
        result["cipher_summary"] = "NONE"
    # Summary AES/CCMP does not provide pairwise + group suite lists or PMF.
    return result


def parse_netsh(output: str) -> ScanResult:
    result = ScanResult(source_tool="Netsh", freshness="cache_or_unspecified")
    ssid, auth, cipher, interface, current = "", "", "", "netsh-unknown", None
    for line in output.splitlines():
        interface_match = re.match(r"\s*(?:Interface name|Schnittstellenname|Nom de l.interface|Nombre de interfaz)\s*:\s*(.+)$", line, re.I)
        if interface_match:
            interface = interface_match[1].strip()
            ssid,auth,cipher,current = "","","",None
            continue
        match = re.match(r"\s*SSID\s+\d+\s*:\s?(.*)$", line, re.I)
        if match:
            ssid, auth, cipher, current = match[1].strip(), "", "", None
            continue
        match = re.match(r"\s*BSSID\s+\d+\s*:\s*([\da-f:]{17})", line, re.I)
        if match:
            current = AccessPoint(ssid, match[1].upper(), interface, "Netsh",
                                  security=normalize_security(auth, cipher),
                                  metadata={"authentication_summary": auth or None,
                                            "encryption_summary": cipher or None})
            result.access_points.append(current)
            continue
        if ":" not in line:
            continue
        label, value = [x.strip() for x in line.split(":", 1)]
        key = next((k for k, labels in LABELS.items() if label.casefold() in labels), None)
        if key == "authentication":
            auth = value
        elif key == "encryption":
            cipher = value
        elif current and key in {"signal", "channel"}:
            number = re.fullmatch(r"(\d+)\s*%?", value)
            if number:
                current.metadata["signal_percent" if key == "signal" else key] = int(number[1])
        elif current and key == "radio":
            current.metadata["radio_type"] = value
        elif current and key == "band":
            current.metadata["band"] = value
    if not result.access_points:
        result.warnings.append("Netsh returned no BSSID records. Check Wi-Fi and Windows location access.")
    if any(not ap.security for ap in result.access_points):
        result.warnings.append("Unrecognized or missing security labels; use Native Wi-Fi or import configuration.")
    raw_count = len(re.findall(r"^\s*BSSID\s+\d+\s*:", output, re.M | re.I))
    if raw_count != len(result.access_points):
        result.warnings.append(f"Netsh supplied {raw_count} BSSID lines but only {len(result.access_points)} valid records were parsed; inspect technical diagnostics.")
    if len(result.access_points) == 1:
        result.warnings.append("Netsh currently exposes one BSSID. This may be cached or limited by Windows/driver state; try Native Wi-Fi to refresh nearby observations.")
    return result


def scan_netsh() -> ScanResult:
    return parse_netsh(execute(["netsh", "wlan", "show", "networks", "mode=bssid"]))
