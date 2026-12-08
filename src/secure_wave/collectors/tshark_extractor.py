"""Offline TShark metadata only: beacon/probe response frames, no payload or upload."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from secure_wave.infrastructure.processes import execute, tool_path

FIELDS = ["frame.time_epoch", "wlan.bssid", "wlan.ssid", "wlan.rsn.akms.type",
          "wlan.rsn.pcs.type", "wlan.rsn.gcs.type", "wlan.rsn.capabilities.mfpc",
          "wlan.rsn.capabilities.mfpr", "wlan.rsn.akms.oui", "wlan.rsn.pcs.oui", "wlan.rsn.gcs.oui"]


def ieee_suite(layer: dict, prefix: str, mapping: dict) -> list[str]:
    """Suite type alone is insufficient: vendor OUIs must not become IEEE suites."""
    types, ouis = layer.get(prefix + ".type", []), layer.get(prefix + ".oui", [])
    values = []
    for index, value in enumerate(types):
        oui = str(ouis[index]).lower() if index < len(ouis) else ""
        try:
            correct = int(oui.replace(":", ""), 16) == 0x000fac if ":" in oui or oui.startswith("0x") or any(c in oui for c in "abcdef") else int(oui) == 0x000fac
        except ValueError:
            correct = False
        values.append(mapping.get(value, "UNKNOWN") if correct else "UNKNOWN")
    return values


def extract_capture(path: Path) -> list[dict]:
    magic = path.open("rb")
    with magic:
        header = magic.read(4)
    if header not in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"}:
        raise ValueError("Invalid PCAP/PCAPNG signature")
    tool = tool_path("tshark")
    if not tool:
        raise RuntimeError("TShark is not installed. CSV/JSON/manual input remain available.")
    supported = execute([tool, "-G", "fields"], timeout=20, limit=32_000_000)
    available = {line.split("\t")[2] for line in supported.splitlines() if line.startswith("F\t") and len(line.split("\t")) > 2}
    required = {"frame.time_epoch", "wlan.bssid"}
    if not required <= available:
        raise RuntimeError("Installed TShark does not expose required WLAN metadata fields")
    selected = [f for f in FIELDS if f in available]
    args = [tool, "-n", "-r", str(path.resolve()), "-Y", "wlan.fc.type_subtype == 8 || wlan.fc.type_subtype == 5", "-T", "json"]
    for name in selected:
        args += ["-e", name]
    packets = json.loads(execute(args, timeout=30))
    if not packets:
        raise ValueError("No IEEE 802.11 beacon/probe response metadata; Ethernet/IP captures cannot supply RSN")
    rows, seen = [], set()
    cipher_map = {"1": "WEP40", "2": "TKIP", "4": "CCMP", "5": "WEP104", "8": "GCMP", "9": "GCMP-256", "10": "CCMP-256"}
    akm_map = {"1": "802.1X", "2": "PSK", "8": "SAE", "9": "FT-SAE", "18": "OWE"}
    for packet in packets[:10000]:
        layer = packet.get("_source", {}).get("layers", {})
        if not layer.get("wlan.bssid") or not layer.get("frame.time_epoch"):
            continue
        bssid = layer["wlan.bssid"][0].upper()
        observed = datetime.fromtimestamp(float(layer["frame.time_epoch"][0]), timezone.utc).isoformat()
        fields = {}
        for tshark, name in (("wlan.rsn.capabilities.mfpc", "pmf_capable"), ("wlan.rsn.capabilities.mfpr", "pmf_required")):
            if layer.get(tshark) and layer[tshark][0] in {"0", "1"}:
                fields[name] = layer[tshark][0] == "1"
        if layer.get("wlan.rsn.pcs.type"):
            fields["pairwise_ciphers"] = ieee_suite(layer, "wlan.rsn.pcs", cipher_map)
        if layer.get("wlan.rsn.gcs.type"):
            fields["group_cipher"] = ieee_suite(layer, "wlan.rsn.gcs", cipher_map)[0]
        if layer.get("wlan.rsn.akms.type"):
            akms = ieee_suite(layer, "wlan.rsn.akms", akm_map)
            fields["akm_suites"] = akms
            fields["protocol"] = "OWE" if akms == ["OWE"] else "WPA2/WPA3-Transition" if set(akms) == {"SAE", "PSK"} else "WPA3-Personal" if akms == ["SAE"] else "WPA2-Personal" if akms == ["PSK"] else "RSN-Enterprise" if akms == ["802.1X"] else "UNKNOWN"
        if "pairwise_ciphers" in fields and "group_cipher" in fields:
            fields["cipher_suites_complete"] = True
        for name, value in fields.items():
            key = (bssid, name, json.dumps(value, sort_keys=True))
            if key not in seen:
                seen.add(key)
                rows.append({"bssid": bssid, "field_name": name, "value": value,
                             "observed_at": observed, "information_basis": "observed"})
    if not rows:
        raise ValueError("Frames contain no supported security fields; do not infer encryption from absent RSN")
    if len(rows) > 1000:
        raise ValueError("Too many metadata rows; filter capture to the target BSSID")
    return rows
