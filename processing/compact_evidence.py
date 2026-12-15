"""Loss-aware projection from Full Evidence 1.0.0 to compact AI context."""
from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
import json

from .management import summarize_management


def _feature(value: dict) -> dict:
    """Keep three-valued semantics while dropping verbose parser provenance."""
    if not isinstance(value, dict) or value.get("status") not in {"known", "unknown", "not_applicable"}:
        return {"status": "unknown", "value": None}
    result = {"status": value["status"], "value": deepcopy(value.get("value"))}
    if value.get("reason"):
        result["reason"] = value["reason"]
    return result


def _event_key(event: dict) -> str:
    return json.dumps([event.get("subtype"), event.get("role"),
                       {name: _feature(value) for name, value in event.get("features", {}).items()}], sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compact_missing(items: list[dict]) -> list[dict]:
    grouped = defaultdict(list)
    for item in items:
        grouped[item.get("reason", "unspecified")].append(item.get("field", "unknown"))
    return [{"reason": reason, "fields": sorted(set(fields))} for reason, fields in sorted(grouped.items())]


def build_compact_evidence(full: dict) -> dict:
    """Retain all security variants, unknowns, conflicts and auditable evidence IDs."""
    refs = full.get("evidence_references", [])
    events_by_frame = {}
    for ref in refs:
        for start, end in ref.get("frame_ranges", []):
            for frame in range(start, end + 1):
                events_by_frame[(ref.get("source_id"), frame)] = ref["id"]

    variants = []
    capture_start = full.get("capture_metadata", {}).get("start_epoch")
    for variant in full.get("advertised_security", []):
        features = variant.get("features", {})
        # SSID is useful in the local Full Evidence artifact but not required for
        # model reasoning. Keep identifiers out of the inference payload.
        variants.append({
            "evidence_id": variant["id"],
            "observation_count": variant.get("count"),
            "first_observed_offset_seconds": round(variant["first_epoch"] - capture_start, 6) if capture_start is not None else None,
            "last_observed_offset_seconds": round(variant["last_epoch"] - capture_start, 6) if capture_start is not None else None,
            "features": {name: _feature(value) for name, value in features.items() if name != "ssid"},
            "wireless_capabilities": {
                name: dict(_feature(value), value=True if value.get("status") == "known" else None)
                for name, value in variant.get("wireless_capabilities", {}).items()
            },
        })

    event_groups = {}
    for event in full.get("observed_connection_security", {}).get("events", []):
        key = _event_key(event)
        item = event_groups.setdefault(key, {
            "subtype": event.get("subtype"),
            "features": {name: _feature(value) for name, value in event.get("features", {}).items()},
            "evidence_refs": [],
            "count": 0,
        })
        if "role" in event:
            item["role"] = event["role"]
        ref = event.get("reference", {})
        eid = events_by_frame.get((ref.get("source_id"), ref.get("frame_number")))
        if eid:
            item["evidence_refs"].append(eid)
        item["count"] += 1
    events = list(event_groups.values())
    for item in events:
        item["evidence_refs"] = sorted(set(item["evidence_refs"]))

    stats = full.get("frame_statistics", {}).get("target_bssid", {})
    compact = {
        "schema_version": "1.0.0",
        "assessment_id": full["assessment_id"],
        "assessment_mode": full.get("assessment_mode"),
        "provenance": {"mock": "synthetic", "connected_only": "local_connection"}.get(full.get("assessment_mode"), "captured"),
        "target": {
            "band": full.get("target_network", {}).get("band"),
            "channel": full.get("target_network", {}).get("channel"),
            "frequency_mhz": full.get("target_network", {}).get("frequency_mhz"),
        },
        "capture": {
            "duration_seconds": full.get("capture_metadata", {}).get("duration_seconds"),
            "truncated_frames": full.get("capture_metadata", {}).get("truncated_frames"),
            "malformed_frames": full.get("capture_metadata", {}).get("malformed_frames"),
        },
        "advertised_security": variants,
        "observations": {
            "frame_statistics": stats,
            "connection_status": full.get("observed_connection_security", {}).get("status", "unknown"),
            "connection_events": events,
            "negotiated_security": _feature(full.get("observed_connection_security", {}).get("negotiated_security", {})),
        },
        "radio_environment": {
            "frequency_mhz": full.get("radio_environment", {}).get("frequency_mhz", []),
            "rssi_dbm": deepcopy(full.get("radio_environment", {}).get("rssi_dbm", {})),
        },
        "missing_information": _compact_missing(full.get("missing_information", [])),
        "conflicting_evidence": deepcopy(full.get("conflicting_evidence", [])),
        "limitations": list(full.get("capture_limitations", [])),
        "privacy": {"anonymized": full.get("privacy", {}).get("anonymized", False), "scope": "selected_bssid"},
    }
    if full.get("extensions", {}).get("collection", {}).get("capture_profile") == "advanced_passive":
        compact["observations"]["advanced_passive"] = summarize_management(events, variants)
    if connected := full.get("extensions", {}).get("connected_assessment"):
        compact["connected"] = deepcopy(connected["projection"])
    return compact


def json_size_report(full: dict, compact: dict) -> dict:
    """Report UTF-8 bytes and an explicitly rough character-based token estimate."""
    full_json = json.dumps(full, ensure_ascii=False, separators=(",", ":"))
    compact_json = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
    before, after = len(full_json.encode("utf-8")), len(compact_json.encode("utf-8"))
    return {
        "full_json_bytes": before,
        "compact_json_bytes": after,
        "reduction_percent": round((1 - after / before) * 100, 2) if before else 0,
        "estimated_tokens": round(len(compact_json) / 4),
        "token_estimate_method": "rough character/4 estimate; no Qwen tokenizer configured",
    }
