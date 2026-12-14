"""Output contract and reference validation against the submitted evidence context."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def validate_ai_output(result: dict, evidence: dict, knowledge: list[dict]) -> None:
    import jsonschema

    schema = json.loads((ROOT / "contracts" / "ai_output.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(result)
    if result["assessment_id"] != evidence["assessment_id"]:
        raise ValueError("AI output assessment_id does not match input evidence")
    if result["analysis_status"] == "error":
        return
    evidence_ids = {v["evidence_id"] for v in evidence.get("advertised_security", [])}
    evidence_ids.update(
        ref for event in evidence.get("observations", {}).get("connection_events", [])
        for ref in event.get("evidence_refs", [])
    )
    evidence_ids.update(
        variant for conflict in evidence.get("conflicting_evidence", [])
        for variant in conflict.get("variant_refs", [])
    )
    knowledge_ids = {item["knowledge_id"] for item in knowledge}
    for finding in result.get("findings", []) + result.get("positive_findings", []):
        unknown_evidence = set(finding["evidence_refs"]) - evidence_ids
        unknown_knowledge = set(finding["knowledge_refs"]) - knowledge_ids
        if unknown_evidence or unknown_knowledge:
            raise ValueError(f"Unknown references in finding {finding['id']}: evidence={sorted(unknown_evidence)}, knowledge={sorted(unknown_knowledge)}")
