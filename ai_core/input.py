"""Shared AI request envelope and preflight checks."""
import json
from pathlib import Path
import re

from jsonschema import Draft202012Validator

from processing.management import summarize_management
from processing.connected import CONNECTED_ONLY_VERSION, PASSIVE_UNAVAILABLE, VERSION as CONNECTED_VERSION, validate_connected
from processing.methodology import RUBRIC, VERSION
from processing.technical_rules import technical_rules

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"
IDENTIFIER = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])")
SECRET = re.compile(r"(?i)(?:-----BEGIN .*PRIVATE KEY-----|\bBearer\s+[\w.-]{8,}|\bsk-[\w-]{12,}|"
                    r"(?:api[_ -]?key|password|secret)\s*[:=]\s*[\w.-]{6,})")
PRIVATE_KEYS = {"ssid", "bssid", "target_bssid", "mac", "password", "passphrase",
                "api_key", "authorization", "packet", "raw", "payload", "capture_path"}


def attach_context(compact, full, quality):
    collection = full.get("extensions", {}).get("collection", {})
    source = "mock" if compact["provenance"] == "synthetic" else collection.get("source", "import_capture")
    events = compact["observations"]["connection_events"]
    advanced = collection.get("capture_profile") == "advanced_passive"
    connected = "connected" in compact
    partial = compact["assessment_mode"] == "connected_only"
    compact["assessment_context"] = {
        "contract_version": CONNECTED_ONLY_VERSION if partial else CONNECTED_VERSION if connected else "1.2.0" if advanced else VERSION,
        **({"passive_status": "unavailable"} if partial else {}),
        **({"assessment_profile": "connected"} if connected else {}),
        **({"capture_profile": "advanced_passive"} if advanced else {}),
        "processing_method": "networkmanager_metadata" if partial else "allowlisted_tshark_metadata",
        "acquisition_source": source,
        "scope": "connected_only" if partial else "management_metadata" if events else "advertisement_only",
        "evidence_quality": quality["status"],
        "methodology": RUBRIC,
        "technical_checks": technical_rules(compact),
    }


def schema(name):
    return json.loads((CONTRACTS / name).read_text(encoding="utf-8"))


def reject_identifiers(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key.casefold() in PRIVATE_KEYS:
                raise ValueError("Private field in AI data")
            reject_identifiers(key)
            reject_identifiers(item)
    elif isinstance(value, list):
        for item in value:
            reject_identifiers(item)
    elif isinstance(value, str) and (IDENTIFIER.search(value) or SECRET.search(value)):
        raise ValueError("Possible identifier or credential in AI data")


def validate_ai_input(payload, *, require_context=False):
    Draft202012Validator(schema("analyzer_input.schema.json")).validate(payload)
    evidence = payload["evidence"]
    Draft202012Validator(schema("compact_input.schema.json")).validate(evidence)
    connected = evidence.get("connected")
    partial = evidence["assessment_mode"] == "connected_only"
    if context := evidence.get("assessment_context"):
        if context["methodology"] != RUBRIC or context["technical_checks"] != technical_rules(evidence):
            raise ValueError("Assessment context does not match the evidence and versioned policy")
        if (context["acquisition_source"] == "mock") != (evidence["provenance"] == "synthetic"):
            raise ValueError("Acquisition source contradicts provenance")
        if (context["scope"] == "management_metadata") != bool(evidence["observations"]["connection_events"]):
            raise ValueError("Assessment scope contradicts observations")
        if (context.get("assessment_profile") == "connected") != (connected is not None):
            raise ValueError("Connected evidence does not match the Assessment profile")
        if partial:
            validate_connected_only(evidence, context, connected)
        elif (context["scope"] == "connected_only" or context["processing_method"] != "allowlisted_tshark_metadata"
              or context["acquisition_source"] == "local_connection" or evidence["provenance"] == "local_connection"
              or "passive_status" in context):
            raise ValueError("Connected-only context contradicts the passive evidence mode")
        elif connected is not None:
            if context["acquisition_source"] != "live_capture" or context.get("capture_profile") != "advanced_passive":
                raise ValueError("Connected evidence requires the live capture profile")
            validate_connected(connected)
        if not partial and context.get("capture_profile") == "advanced_passive":
            observations = evidence["observations"]
            events = observations["connection_events"]
            if context["contract_version"] != (CONNECTED_VERSION if connected is not None else "1.2.0") or any("role" not in event for event in events):
                raise ValueError("Advanced capture requires versioned management roles")
            if observations.get("advanced_passive") != summarize_management(events, evidence["advertised_security"]):
                raise ValueError("Management summary does not match its evidence")
        elif not partial and (context["contract_version"] != VERSION
              or "advanced_passive" in evidence["observations"]
              or (context["acquisition_source"] == "live_capture" and context["scope"] != "advertisement_only")):
            raise ValueError("Legacy capture scope does not support advanced management evidence")
    elif require_context or connected is not None or partial:
        raise ValueError("Prepare a versioned assessment input before invoking this provider")
    ids = [item["knowledge_id"] for item in payload["knowledge"]]
    if len(ids) != len(set(ids)):
        raise ValueError("Repeated Knowledge ID")
    reject_identifiers(payload)


def validate_connected_only(evidence, context, connected):
    expected = {"contract_version": CONNECTED_ONLY_VERSION, "processing_method": "networkmanager_metadata",
                "acquisition_source": "local_connection", "scope": "connected_only",
                "passive_status": "unavailable", "evidence_quality": "PARTIAL_EVIDENCE"}
    if any(context.get(key) != value for key, value in expected.items()) or "capture_profile" in context:
        raise ValueError("Incorrect context for connected-only Assessment")
    observations = evidence["observations"]
    frames = observations["frame_statistics"]
    if (not connected or not connected["connected_security"] or evidence["provenance"] != "local_connection"
            or PASSIVE_UNAVAILABLE not in evidence["limitations"] or evidence["advertised_security"]
            or evidence["conflicting_evidence"] or any(value is not None for value in evidence["capture"].values())
            or observations["connection_status"] != "unknown" or observations["negotiated_security"]["value"] is not None
            or observations["connection_events"] or "advanced_passive" in observations or frames["total_frames"]
            or frames.get("ieee80211_frames") or frames.get("protected_frames") or frames.get("retry_frames")
            or any(frames.get("subtypes", {}).values()) or any(frames.get("frame_types", {}).values())
            or evidence["radio_environment"]["frequency_mhz"] or evidence["radio_environment"]["rssi_dbm"]["samples"]):
        raise ValueError("Connected-only Assessment requires verified USB evidence and no passive observations")
    validate_connected(connected)
