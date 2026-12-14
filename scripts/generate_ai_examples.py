"""Generate explicitly synthetic compact inputs and a separate evaluation rubric."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

from collector.pipeline import Assessment, anonymize, validate
from processing.compact_evidence import build_compact_evidence
from tests.wifi_evidence.fixtures import BSSID, synthetic_row


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "examples" / "compact"
SCENARIOS = {
    "open_wifi": {"privacy": False, "rsn_version": None, "group_cipher": None, "pairwise_ciphers": None, "akm_suites": None, "pmf_capable": None, "pmf_required": None, "wps": False, "expected": ["no advertised RSN suite", "unknown is not false"]},
    "wpa2_ccmp": {"akm": ["PSK"], "cipher": 4, "expected": ["PSK and CCMP suite advertised"]},
    "wpa2_tkip": {"akm": ["PSK"], "cipher": 2, "expected": ["TKIP suite advertised"]},
    "wpa3_personal": {"akm": ["SAE"], "cipher": 4, "pmfc": True, "pmfr": True, "expected": ["SAE and PMF required advertised"]},
    "wpa2_wpa3_transition": {"akm": ["PSK", "SAE"], "cipher": 4, "pmfc": True, "pmfr": False, "expected": ["PSK and SAE suites advertised", "PMF capable, requirement not advertised"]},
    "pmf_not_advertised": {"pmfc": False, "pmfr": False, "expected": ["MFPC false and MFPR false are distinct known values"]},
    "pmf_optional": {"pmfc": True, "pmfr": False, "expected": ["PMF capable and not required"]},
    "pmf_required": {"pmfc": True, "pmfr": True, "expected": ["PMF capable and required"]},
    "wps_advertised": {"wps": True, "expected": ["WPS advertisement observed", "PIN state is not inferred"]},
    "missing_fields": {"missing": True, "expected": ["security fields unknown", "negotiated security unknown"]},
    "conflicting_configuration": {"conflict": True, "expected": ["two observed variants disagree", "capture does not establish the cause"]},
}


def set_value(feature, value, known=True):
    feature["status"] = "known" if known else "unknown"
    feature["value"] = value if known else None


def make_full(name, spec):
    row = synthetic_row(
        pmfc=str(spec.get("pmfc", False)).title(),
        pmfr=str(spec.get("pmfr", False)).title(),
        akm="2", cipher=str(spec.get("cipher", 4)), wps=spec.get("wps", False),
    )
    if spec.get("missing"):
        row = synthetic_row()
        for key in list(row):
            if key.startswith("wlan.rsn.") or key == "wlan.fixed.capabilities.privacy":
                row.pop(key)
    if "privacy" in spec:
        row["wlan.fixed.capabilities.privacy"] = [str(spec["privacy"]).title()]
    if "akm" in spec:
        row["wlan.rsn.akms.type"] = [{"PSK": "2", "SAE": "8"}[v] for v in spec["akm"]]
        row["wlan.rsn.akms.oui"] = ["4012"] * len(spec["akm"])
    rows = [row]
    if spec.get("conflict"):
        rows = [
            synthetic_row(1, pmfc="False", pmfr="False"),
            synthetic_row(2, pmfc="True", pmfr="False"),
        ]
    full = Assessment(rows, mode="mock").build(BSSID)
    validate(full)
    full = anonymize(full)
    features = full["advertised_security"][0]["features"]
    if spec.get("missing"):
        for key in ("privacy", "rsn_version", "group_cipher", "pairwise_ciphers", "akm_suites", "pmf_capable", "pmf_required"):
            set_value(features[key], None, known=False)
        full["missing_information"].append({"field": "negotiated_security", "reason": "not observed"})
    if "privacy" in spec:
        set_value(features["privacy"], spec["privacy"])
    if "rsn_version" in spec and spec["rsn_version"] is None:
        set_value(features["rsn_version"], None, known=False)
        for key in ("group_cipher", "pairwise_ciphers", "akm_suites"):
            set_value(features[key], None, known=False)
        set_value(features["security_protocol"], None, known=False)
    if "cipher" in spec:
        cipher_name = {2: "TKIP", 4: "CCMP-128"}[spec["cipher"]]
        suite = {"oui": 4012, "type": spec["cipher"], "name": cipher_name}
        set_value(features["group_cipher"], [suite])
        set_value(features["pairwise_ciphers"], [suite])
    if "akm" in spec:
        suites = [{"oui": 4012, "type": {"PSK": 2, "SAE": 8}[name], "name": name} for name in spec["akm"]]
        set_value(features["akm_suites"], suites)
    for key, source in (("pmf_capable", "pmfc"), ("pmf_required", "pmfr")):
        if source in spec:
            set_value(features[key], spec[source])
    if spec.get("wps"):
        set_value(features["wps_advertisement"], True)
    return full


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    ground_truth = {}
    for name, spec in SCENARIOS.items():
        full = make_full(name, spec)
        compact = build_compact_evidence(full)
        (OUTPUT / (name + ".json")).write_text(json.dumps(compact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        ground_truth[name] = {"provenance": "synthetic", "expected_evidence_interpretations": spec["expected"]}
    (OUTPUT / "GROUND_TRUTH.json").write_text(json.dumps(ground_truth, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
