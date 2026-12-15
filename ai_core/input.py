"""Shared AI request envelope and preflight checks."""
import json
from pathlib import Path
import re

from jsonschema import Draft202012Validator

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
    compact["assessment_context"] = {
        "contract_version": VERSION,
        "processing_method": "allowlisted_tshark_metadata",
        "acquisition_source": source,
        "scope": "management_metadata" if events else "advertisement_only",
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
    if context := evidence.get("assessment_context"):
        if context["methodology"] != RUBRIC or context["technical_checks"] != technical_rules(evidence):
            raise ValueError("Assessment context does not match the evidence and versioned policy")
        if (context["acquisition_source"] == "mock") != (evidence["provenance"] == "synthetic"):
            raise ValueError("Acquisition source contradicts provenance")
        if (context["scope"] == "management_metadata") != bool(evidence["observations"]["connection_events"]):
            raise ValueError("Assessment scope contradicts observations")
        if context["acquisition_source"] == "live_capture" and context["scope"] != "advertisement_only":
            raise ValueError("Live capture must contain advertisement evidence only")
    elif require_context:
        raise ValueError("Prepare a versioned assessment input before invoking this provider")
    ids = [item["knowledge_id"] for item in payload["knowledge"]]
    if len(ids) != len(set(ids)):
        raise ValueError("Repeated Knowledge ID")
    reject_identifiers(payload)
