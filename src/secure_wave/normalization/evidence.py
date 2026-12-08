"""Typed allowlisted evidence, append-only merging and explicit field resolution."""
from __future__ import annotations

import copy
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from secure_wave.paths import PROJECT_ROOT

from jsonschema import Draft202012Validator, FormatChecker

from secure_wave.domain.models import AccessPoint, identifier, timestamp

BOOL_FIELDS = set("pmf_capable pmf_required wps_advertised wps_pin_enabled wps_supported require_wpa3_only password_unique_nondefault password_avoids_common admin_shared_factory_credentials admin_web_enabled management_in_scope firmware_supported security_updates_current security_update_pending guest_enabled guest_isolation client_isolation_required client_isolation_enabled wan_admin_supported wan_admin_enabled wan_admin_needed wan_admin_source_restricted enterprise_server_validation enterprise_trust_restricted wpa1_offered legacy_cipher_offered cipher_suites_complete security_ie_invalid".split())
LIST_FIELDS = {"pairwise_ciphers", "akm_suites"}
TEXT_FIELDS = {"protocol", "group_cipher", "cipher_summary", "admin_transport", "firmware_version",
               "router_model", "firmware_status_source", "eap_method", "password_type"}
FIELDS = BOOL_FIELDS | LIST_FIELDS | TEXT_FIELDS | {"password_min_length"}
PROTOCOLS = {"Open", "OWE", "WEP", "WPA1", "WPA2-Personal", "WPA2-Enterprise", "RSN-Enterprise", "WPA3-Personal",
             "WPA3-Enterprise", "WPA2/WPA3-Transition", "UNKNOWN"}
SCHEMA = PROJECT_ROOT / "docs/developer/design/normalized_snapshot.schema.json"
MAC = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}")


def valid_time(value: str) -> str:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Observation time must include a timezone")
    if (parsed - datetime.now(timezone.utc)).total_seconds() > 300:
        raise ValueError("Observation time is in the future")
    return parsed.isoformat()


def normalize_value(name: str, value):
    if name not in FIELDS:
        raise ValueError("Unsupported field; actual credentials and secrets are not accepted.")
    if value is None or value == "Unknown":
        return None
    if name in BOOL_FIELDS:
        if type(value) is bool:
            return value
        if isinstance(value, str) and value.lower() in {"true", "false"}:
            return value.lower() == "true"
        raise ValueError(f"{name} requires true/false/Unknown")
    if name == "password_min_length":
        if isinstance(value, str) and value.isdigit():
            value = int(value)
        if type(value) is not int or not 1 <= value <= 128:
            raise ValueError("Declared minimum length must be an integer from 1 to 128")
        return value
    if name in LIST_FIELDS:
        if isinstance(value, str):
            value = [x.strip() for x in value.split(";") if x.strip()]
        if not isinstance(value, list) or not 1 <= len(value) <= 64 or any(not isinstance(x, str) or len(x) > 128 for x in value):
            raise ValueError("Invalid suite list")
        allowed = {"WEP40", "WEP104", "TKIP", "CCMP", "CCMP-256", "GCMP", "GCMP-256", "USE_GROUP", "UNKNOWN"} if name == "pairwise_ciphers" else {"802.1X", "PSK", "FT-802.1X", "FT-PSK", "802.1X-SHA256", "PSK-SHA256", "SAE", "FT-SAE", "802.1X-SUITE-B", "802.1X-192", "OWE", "UNKNOWN"}
        if any(x not in allowed and not re.fullmatch(r"UNKNOWN:[0-9a-fA-F]{1,16}", x) for x in value):
            raise ValueError("Unrecognized suite; use UNKNOWN for unsupported values")
        return sorted(set(value))
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise ValueError(f"Invalid {name}")
    value = value.strip()
    if name == "protocol" and value not in PROTOCOLS:
        return "UNKNOWN"
    if name in {"group_cipher", "cipher_summary"}:
        allowed = {"WEP", "WEP40", "WEP104", "TKIP", "CCMP", "CCMP-256", "GCMP", "GCMP-256", "AES", "NONE", "UNKNOWN", "USE_GROUP"}
        if value not in allowed and not re.fullmatch(r"UNKNOWN:[0-9a-fA-F]{1,16}", value):
            raise ValueError("Unrecognized cipher; use UNKNOWN for unsupported values")
    if name == "eap_method" and value not in {"EAP-TLS", "PEAP", "EAP-TTLS", "OTHER", "UNKNOWN"}:
        raise ValueError("Use a documented EAP method or OTHER")
    if name == "password_type" and value not in {"passphrase", "raw_psk", "UNKNOWN"}:
        raise ValueError("Password type must be passphrase/raw_psk/UNKNOWN; never enter the password")
    if name == "admin_transport":
        value = value.upper()
        if value not in {"HTTP", "HTTPS", "OTHER"}:
            raise ValueError("Transport must be HTTP, HTTPS or OTHER")
    return value


def make_evidence(target_id: str, name: str, value, *, source="automatically_observed",
                  tool="Native Wi-Fi", observed_at=None, basis="observed",
                  verification="unverified", notes="", availability=None) -> dict:
    normalized = normalize_value(name, value)
    availability = availability or ("unknown" if normalized is None else "known")
    if availability not in {"known", "unknown", "not_observed", "not_applicable"}:
        raise ValueError("Invalid evidence availability")
    if availability != "known":
        normalized = None
    if verification == "verified" and not notes.strip():
        raise ValueError("Verification requires an explanation")
    return {"evidence_id": identifier("ev"), "target_id": target_id, "field_name": name,
            "raw_value": value, "normalized_value": normalized, "source_type": source,
            "source_tool": tool, "observed_at": valid_time(observed_at or timestamp()),
            "verification_status": verification, "availability_status": availability,
            "notes": notes, "information_basis": basis}


def snapshot_for(ap: AccessPoint | None = None, mode="quick") -> dict:
    if mode not in {"quick", "advanced"}:
        raise ValueError("Unknown assessment mode")
    target_id = identifier("target")
    snapshot = {"schema_version": "0.2-draft", "snapshot_id": identifier("snapshot"),
                "created_at": timestamp(), "synthetic": False, "assessment_mode": mode,
                "target": {"target_id": target_id, "kind": "observed_ap" if ap else "manual",
                           "ssid_display": ap.ssid if ap else None, "bssid": ap.bssid if ap else None,
                           "interface_id": ap.interface_id if ap else None},
                "scope": {"configuration": True, "administration": mode == "advanced",
                          "local_devices": False, "intrusion_detection": False, "usage_context": "unknown"},
                "evidence": [], "field_resolutions": []}
    if ap:
        snapshot["evidence"] = [make_evidence(target_id, k, v, tool=ap.source_tool, observed_at=ap.observed_at)
                                for k, v in ap.security.items() if k in FIELDS]
    validate_snapshot(snapshot)
    return snapshot


def validate_snapshot(snapshot: dict) -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(snapshot)
    target = snapshot["target"]
    if target["bssid"] and not MAC.fullmatch(target["bssid"]):
        raise ValueError("Invalid target BSSID")
    ids = [e["evidence_id"] for e in snapshot["evidence"]]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate evidence IDs")
    for e in snapshot["evidence"]:
        if e["target_id"] != target["target_id"]:
            raise ValueError("Evidence belongs to another target")
        valid_time(e["observed_at"])
        if e["field_name"] not in FIELDS:
            raise ValueError("Evidence field is not allowlisted")
        normalized = normalize_value(e["field_name"], e["normalized_value"])
        if normalized != e["normalized_value"]:
            raise ValueError("Evidence is not normalized")
    for resolution in snapshot["field_resolutions"]:
        candidates = [e["evidence_id"] for e in snapshot["evidence"] if e["field_name"] == resolution["field_name"]]
        if not set(resolution["candidate_evidence_ids"]) <= set(candidates) or not set(resolution["chosen_evidence_ids"]) <= set(candidates):
            raise ValueError("Invalid resolution evidence IDs")
        if resolution["state"] == "known" and (not resolution["chosen_evidence_ids"] or not resolution["reason"].strip()):
            raise ValueError("A resolution needs evidence and a reason")
        if resolution["state"] == "known":
            chosen = [e for e in snapshot["evidence"] if e["evidence_id"] in resolution["chosen_evidence_ids"]]
            if any(e["availability_status"] != "known" or e["verification_status"] == "rejected" for e in chosen) or len({json.dumps(e["normalized_value"], sort_keys=True) for e in chosen}) != 1:
                raise ValueError("Resolution must select agreeing, accepted known evidence")


def merge(snapshot: dict, evidence: list[dict]) -> dict:
    result = copy.deepcopy(snapshot)
    result["evidence"].extend(copy.deepcopy(evidence))
    # Adding evidence invalidates previous resolutions for the changed fields.
    changed = {e["field_name"] for e in evidence}
    result["field_resolutions"] = [r for r in result["field_resolutions"] if r["field_name"] not in changed]
    result["snapshot_id"] = identifier("snapshot")
    validate_snapshot(result)
    return result


def resolve_field(snapshot: dict, field: str, chosen_ids: list[str], reason: str) -> dict:
    result = copy.deepcopy(snapshot)
    candidates = [e for e in result["evidence"] if e["field_name"] == field]
    chosen = [e for e in candidates if e["evidence_id"] in chosen_ids]
    if not chosen or len(chosen) != len(chosen_ids) or not reason.strip() or any(e["availability_status"] != "known" or e["verification_status"] == "rejected" for e in chosen):
        raise ValueError("Select known evidence and record a resolution reason")
    if len({json.dumps(e["normalized_value"], sort_keys=True) for e in chosen}) != 1:
        raise ValueError("Chosen evidence still conflicts")
    result["field_resolutions"] = [r for r in result["field_resolutions"] if r["field_name"] != field]
    result["field_resolutions"].append({"field_name": field, "state": "known",
        "candidate_evidence_ids": [e["evidence_id"] for e in candidates], "chosen_evidence_ids": chosen_ids,
        "reason": timestamp() + " " + reason})
    result["snapshot_id"] = identifier("snapshot")
    validate_snapshot(result)
    return result


class EvidenceView:
    """Resolve equal observations; conflicts need a recorded user choice."""
    def __init__(self, snapshot: dict):
        self.snapshot = snapshot
        self.used, self.missing, self.conflicts = set(), set(), set()

    def get(self, field: str, optional: bool = False):
        candidates = [e for e in self.snapshot["evidence"] if e["field_name"] == field and e["verification_status"] != "rejected"]
        selected = next((r for r in self.snapshot["field_resolutions"] if r["field_name"] == field and r["state"] == "known"), None)
        if selected:
            candidates = [e for e in candidates if e["evidence_id"] in selected["chosen_evidence_ids"]]
        known = [e for e in candidates if e["availability_status"] == "known"]
        if len({json.dumps(e["normalized_value"], sort_keys=True) for e in known}) > 1:
            self.conflicts.add(field)
            self.used.update(e["evidence_id"] for e in known)
            return None
        if not known:
            if not optional:
                self.missing.add(field)
            self.used.update(e["evidence_id"] for e in candidates)
            return None
        self.used.update(e["evidence_id"] for e in known)
        return known[0]["normalized_value"]
