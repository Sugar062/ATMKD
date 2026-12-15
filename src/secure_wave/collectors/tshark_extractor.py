"""Compatibility projection for the old metadata snapshot reader."""

from datetime import datetime, timezone
import json
from pathlib import Path

from collector.classification import first
from collector.normalization import number
from collector.reader import PcapReader
from collector.security import extract
from processing.technical_rules import known, profiles

LABELS = {
    "wifi.transition": "WPA2/WPA3-Transition", "wifi.wpa3_personal": "WPA3-Personal",
    "wifi.wpa2_personal": "WPA2-Personal", "wifi.wpa2_enterprise": "RSN-Enterprise",
    "wifi.owe": "OWE", "wifi.wpa": "WPA1", "wifi.wep": "WEP", "wifi.open": "Open",
}


def legacy_values(features):
    fields = {}
    for name in ("pmf_capable", "pmf_required"):
        value = known(features, name)
        if type(value) is bool:
            fields[name] = value

    def legacy_names(name):
        return [item["name"].replace("CCMP-128", "CCMP").replace("GCMP-128", "GCMP")
                if item["name"] != "unknown" else "UNKNOWN"
                for item in (known(features, name) or [])]

    pair = legacy_names("pairwise_ciphers")
    group = legacy_names("group_cipher")
    akms = legacy_names("akm_suites")
    if pair:
        fields["pairwise_ciphers"] = pair
    if len(group) == 1:
        fields["group_cipher"] = group[0]
    if akms:
        fields["akm_suites"] = akms
    if len(group) == 1 and pair and "UNKNOWN" not in pair + group:
        fields["cipher_suites_complete"] = True
    candidates = profiles(features)
    if len(candidates) == 1 and candidates[0] in LABELS:
        fields["protocol"] = LABELS[candidates[0]]
    elif set(candidates) == {"wifi.wpa2_enterprise", "wifi.wpa3_enterprise"}:
        fields["protocol"] = "RSN-Enterprise"
    return fields


def extract_capture(path: Path) -> list[dict]:
    reader = PcapReader()
    rows, seen = [], set()
    for packet in reader.read(path):
        if number(first(packet, "wlan.fc.type_subtype")) not in (5, 8):
            continue
        bssid = first(packet, "wlan.bssid")
        timestamp = first(packet, "frame.time_epoch")
        if not bssid or not timestamp:
            continue
        observed = datetime.fromtimestamp(float(timestamp), timezone.utc).isoformat()
        for field, value in legacy_values(extract(packet, reader.unsupported)).items():
            key = (bssid.upper(), field, json.dumps(value, sort_keys=True))
            if key not in seen:
                seen.add(key)
                rows.append(dict(bssid=key[0], field_name=field, value=value,
                                 observed_at=observed, information_basis="observed"))
    if not rows:
        raise ValueError("No supported Beacon/Probe Response metadata")
    if len(rows) > 1000:
        raise ValueError("Too many metadata rows; filter capture to the target BSSID")
    return rows
