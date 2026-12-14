import json
from pathlib import Path

import jsonschema
import pytest

from ai_core.analyzer import configure_analyzer, get_analyzer, reset_analyzer
from ai_core.interface import AIAnalyzer
from collector.pipeline import validate
from knowledge_base.retriever import retrieve_knowledge
from processing.compact_evidence import build_compact_evidence, json_size_report
from processing.validate_ai_output import validate_ai_output
from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment, synthetic_row

ROOT = Path(__file__).resolve().parents[1]


def test_compact_keeps_unknown_variants_and_cross_references():
    assessment = synthetic_assessment([
        synthetic_row(1, pmfc="False"), synthetic_row(2, pmfc="True"),
        synthetic_row(3, subtype=11),
    ])
    full = assessment.build(BSSID)
    validate(full)
    compact = build_compact_evidence(full)
    schema = json.loads((ROOT / "contracts/compact_input.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(compact)
    assert len(compact["advertised_security"]) == 2
    assert compact["conflicting_evidence"]
    assert all(item["evidence_id"].startswith("advertisement-") for item in compact["advertised_security"])
    event_refs = compact["observations"]["connection_events"][0]["evidence_refs"]
    assert event_refs and any(ref["id"] == event_refs[0] for ref in full["evidence_references"])
    assert compact["observations"]["negotiated_security"] == {"status": "unknown", "value": None}
    assert not {"risk_score", "overall_risk", "is_secure", "security_rating", "vulnerability_conclusion"} & compact.keys()
    assert json_size_report(full, compact)["compact_json_bytes"] < json_size_report(full, compact)["full_json_bytes"]


def test_retrieval_is_relevant_and_can_be_disabled():
    evidence = build_compact_evidence(synthetic_assessment().build(BSSID))
    knowledge = retrieve_knowledge(evidence)
    assert knowledge
    assert all(item["knowledge_id"] and item["sources"] for item in knowledge)
    assert retrieve_knowledge(evidence, enabled=False) == []


def test_all_synthetic_examples_match_the_compact_contract():
    schema = json.loads((ROOT / "contracts/compact_input.schema.json").read_text(encoding="utf-8"))
    for path in sorted((ROOT / "examples/compact").glob("*.json")):
        if path.name == "GROUND_TRUTH.json":
            continue
        example = json.loads(path.read_text(encoding="utf-8"))
        assert example["provenance"] == "synthetic"
        jsonschema.Draft202012Validator(schema).validate(example)
        assert not {"risk_score", "overall_risk", "is_secure"} & example.keys()
        if path.stem == "conflicting_configuration":
            assert len(example["advertised_security"]) == 2
            assert example["conflicting_evidence"]


def test_default_analyzer_is_structured_not_configured():
    reset_analyzer()
    compact = build_compact_evidence(synthetic_assessment().build(BSSID))
    result = get_analyzer().analyze(compact, [])
    assert result["error"]["code"] == "AI_NOT_CONFIGURED"
    schema = json.loads((ROOT / "contracts/ai_output.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(result)
    validate_ai_output(result, compact, [])


def test_mock_analyzer_receives_compact_evidence_and_selected_knowledge():
    compact = build_compact_evidence(synthetic_assessment().build(BSSID))
    knowledge = retrieve_knowledge(compact)
    result = {
        "schema_version": "1.0.0", "assessment_id": compact["assessment_id"],
        "analysis_status": "completed", "model": "test-provider",
        "overall_risk": "INSUFFICIENT_EVIDENCE", "summary": "Synthetic contract test.",
        "findings": [], "positive_findings": [], "unknown_information": [],
        "limitations": ["Synthetic test only"],
    }

    class CapturingAnalyzer(AIAnalyzer):
        seen = None

        def analyze(self, evidence, knowledge):
            self.seen = (evidence, knowledge)
            return result

    analyzer = CapturingAnalyzer()
    try:
        configure_analyzer(analyzer)
        assert get_analyzer().analyze(compact, knowledge) is result
        assert analyzer.seen == (compact, knowledge)
        validate_ai_output(result, compact, knowledge)
        schema = json.loads((ROOT / "contracts/ai_output.schema.json").read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator(schema).validate(result)
    finally:
        reset_analyzer()


def test_invalid_evidence_reference_is_rejected():
    compact = build_compact_evidence(synthetic_assessment().build(BSSID))
    result = {
        "schema_version": "1.0.0", "assessment_id": compact["assessment_id"],
        "analysis_status": "completed", "model": "test-provider",
        "overall_risk": "LOW", "summary": "Synthetic", "findings": [{
            "id": "finding-1", "category": "test", "severity": "LOW",
            "observation": "synthetic", "reasoning": "synthetic",
            "evidence_refs": ["missing-id"], "knowledge_refs": [], "recommendation": "test",
        }], "positive_findings": [], "unknown_information": [], "limitations": [],
    }
    with pytest.raises(ValueError, match="Unknown references"):
        validate_ai_output(result, compact, [])
    finding = result["findings"][0]
    finding["evidence_refs"] = [compact["advertised_security"][0]["evidence_id"]]
    finding["knowledge_refs"] = ["missing-topic"]
    with pytest.raises(ValueError, match="Unknown references"):
        validate_ai_output(result, compact, [])


def test_error_identity_and_invalid_schema():
    compact = {"assessment_id": "expected"}
    with pytest.raises(jsonschema.ValidationError):
        validate_ai_output({}, compact, [])
    with pytest.raises(ValueError, match="assessment_id"):
        validate_ai_output(get_analyzer().analyze({"assessment_id": "other"}, []), compact, [])
