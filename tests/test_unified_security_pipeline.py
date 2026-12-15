"""Synthetic contract tests and opt-in replay of a private, permitted capture."""
import io
import json
import os
from pathlib import Path
from threading import Event

import pytest

from ai_core.analyzer import configure_analyzer, reset_analyzer
from ai_core.egress import validate_capture_egress
from ai_core.input import validate_ai_input
from ai_core.prompt import SYSTEM
from ai_core.providers.openai_compatible import CaptureOpenAIAnalyzer
from application.wifi_evidence.service import WifiEvidenceService
from application.wifi_evidence.workflow import analyze_saved, save_import
from collector.security import extract
from knowledge_base.retriever import retrieve_knowledge
from processing.technical_rules import profiles
from processing.validate_ai_output import validate_ai_output
from secure_wave.ai.provider import ProviderSettings
from secure_wave.collectors.tshark_extractor import extract_capture
from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment, synthetic_row


@pytest.fixture
def payload():
    data = WifiEvidenceService().build_evidence(synthetic_assessment([synthetic_row(1, pmfc="True")]), BSSID)
    return dict(evidence=data["compact"], knowledge=data["knowledge"])


def response(payload):
    return {
        "schema_version": "1.1.0",
        "assessment_id": payload["evidence"]["assessment_id"],
        "analysis_status": "completed",
        "model": "synthetic-transport",
        "overall_risk": "INSUFFICIENT_EVIDENCE",
        "evidence_state": "INSUFFICIENT",
        "summary": "The advertisement alone leaves deployment context incomplete.",
        "findings": [],
        "positive_findings": [{
            "id": "pmf-observation", "category": "pmf", "claim": {"field": "pmf_capable", "value": True},
            "observation": "The advertised MFPC bit is set.",
            "reasoning": "The AP advertises capability. Client use remains unverified.",
            "evidence_refs": ["advertisement-1"], "knowledge_refs": ["wifi.pmf"],
            "recommendation": "Check the intended PMF policy and peer compatibility.",
        }],
        "unknown_information": ["Management protection negotiated by clients is outside the sample."],
        "limitations": ["Synthetic advertisement fixture"],
        "rule_disagreements": [],
    }


@pytest.mark.parametrize("protocol", ["chat_completions", "responses"])
def test_transport_uses_common_prompt_and_reduced_payload(payload, protocol):
    output = response(payload)

    def transport(request, **kwargs):
        wire = json.loads(request.data)
        assert BSSID not in request.data.decode() and "TestAP" not in request.data.decode()
        assert "synthetic-placeholder" not in request.data.decode()
        if protocol == "responses":
            assert wire["instructions"] == SYSTEM
            assert json.loads(wire["input"][0]["content"][0]["text"]) == payload
            assert wire["store"] is False
            data = {"status": "completed", "output": [{"type": "message", "role": "assistant",
                     "content": [{"type": "output_text", "text": json.dumps(output)}]}]}
        else:
            assert wire["messages"][0]["content"] == SYSTEM
            assert json.loads(wire["messages"][1]["content"]) == payload
            data = {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(output)}}]}
        return io.BytesIO(json.dumps(data).encode())

    settings = ProviderSettings(model="synthetic-transport", base_url="https://example.invalid/v1",
                                api_protocol=protocol)
    assert CaptureOpenAIAnalyzer(settings, "synthetic-placeholder", transport=transport).analyze(**payload) == output


@pytest.mark.parametrize("alter", ["unsubstantiated", "evidence_id", "knowledge_id", "irrelevant",
                                   "scope", "missing_support", "wrong_value", "inconsistent_coverage"])
def test_validator_rejects_invalid_outputs(payload, alter):
    result = response(payload)
    finding = result["positive_findings"][0]
    if alter == "unsubstantiated":
        result.update(overall_risk="HIGH", evidence_state="PARTIAL")
    elif alter == "evidence_id":
        finding["evidence_refs"] = ["unseen-frame"]
    elif alter == "knowledge_id":
        finding["knowledge_refs"] = ["unknown-topic"]
    elif alter == "irrelevant":
        finding["knowledge_refs"] = ["wifi.cipher"]
    elif alter == "scope":
        result["summary"] = "WPS PIN is enabled."
    elif alter == "wrong_value":
        finding["claim"]["value"] = False
    elif alter == "missing_support":
        finding["category"] = "wps"
        finding["knowledge_refs"] = ["wifi.wps"]
    else:
        result["evidence_state"] = "PARTIAL"
    with pytest.raises(ValueError):
        validate_ai_output(result, **payload)


@pytest.mark.parametrize("case, expected", [
    ("open", "wifi.open"), ("wep", "wifi.wep"), ("wpa", "wifi.wpa"),
    ("psk", "wifi.wpa2_personal"), ("enterprise", "wifi.wpa2_enterprise"),
    ("sae", "wifi.wpa3_personal"), ("wpa3_ent", "wifi.wpa3_enterprise"),
    ("transition", "wifi.transition"), ("owe", "wifi.owe"),
])
def test_profile_is_retrieved_for_decoded_evidence(case, expected):
    packet = synthetic_row()
    if case == "open":
        packet = {key: value for key, value in packet.items() if not key.startswith("wlan.rsn.")}
        packet["wlan.fixed.capabilities.privacy"] = ["False"]
    elif case == "wep":
        packet["wlan.rsn.pcs.type"] = ["1"]
    elif case == "wpa":
        packet["wlan.wfa.ie.wpa.version"] = ["1"]
        packet["wlan.wfa.ie.wpa.ucs.type"] = ["2"]
        packet["wlan.wfa.ie.wpa.ucs.oui"] = ["00:50:f2"]
    elif case in {"enterprise", "sae", "wpa3_ent", "transition", "owe"}:
        values = {"enterprise": ["1"], "sae": ["8"], "wpa3_ent": ["12"],
                  "transition": ["2", "8"], "owe": ["18"]}[case]
        packet["wlan.rsn.akms.type"] = values
        packet["wlan.rsn.akms.oui"] = ["4012"] * len(values)
    data = WifiEvidenceService().build_evidence(synthetic_assessment([packet]), BSSID)
    assert expected in profiles(data["compact"]["advertised_security"][0]["features"])
    assert expected in {item["knowledge_id"] for item in data["knowledge"]}


@pytest.mark.parametrize("text, expected", [("0", False), ("1", True), ("TrUe", True), ("FALSE", False)])
def test_boolean_and_unknown_provenance(text, expected):
    row = synthetic_row(1, pmfc=text)
    row.pop("wlan.rsn.capabilities.mfpr")
    row["wlan.rsnx.sae_hash_to_element"] = ["invalid"]
    row["wlan.rsn.akms.type"] = ["255"]
    features = extract(row, unsupported=["wlan.rsn.capabilities.mfpr"])
    assert features["pmf_capable"]["value"] is expected
    assert features["pmf_required"]["reason"] == "unsupported"
    assert features["wps_advertisement"]["reason"] == "not_observed"
    assert features["sae_hash_to_element"]["reason"] == "malformed"
    assert features["akm_suites"]["value"][0]["name"] == "unknown"


def test_conflict_is_reported_without_rating_risk():
    data = WifiEvidenceService().build_evidence(synthetic_assessment([
        synthetic_row(1, pmfc="True"), synthetic_row(2, pmfc="False")]), BSSID)
    context = data["compact"]["assessment_context"]
    assert context["evidence_quality"] == "PARTIAL_EVIDENCE"
    assert any(check["status"] == "conflicting" for check in context["technical_checks"])
    assert "overall_risk" not in data["compact"]


def test_required_topics_cannot_be_silently_dropped(payload):
    evidence = payload["evidence"]
    ids = {item["knowledge_id"] for item in retrieve_knowledge(evidence, limit=0)}
    assert {"wifi.pmf", "evidence.passive_capture", "assessment.risk_uncertainty"} <= ids
    with pytest.raises(ValueError, match="budget"):
        retrieve_knowledge(evidence, max_bytes=30)


def test_input_rejects_direct_identifier(payload):
    payload["evidence"]["limitations"].append("Target 12:34:56:78:9a:bc")
    with pytest.raises(ValueError, match="identifier"):
        validate_ai_input(payload)


def test_expected_capture_example_and_privacy_gate():
    folder = Path(__file__).resolve().parents[1] / "examples" / "ai_handoff"
    payload = json.loads((folder / "synthetic_transition_input.json").read_text())
    result = json.loads((folder / "synthetic_transition_response.json").read_text())
    validate_ai_input(payload, require_context=True)
    validate_capture_egress(payload["evidence"])
    validate_ai_output(result, **payload)
    payload["evidence"]["limitations"].append("Freeform data including private-network-name")
    with pytest.raises(ValueError, match="Unrecognized capture limitation"):
        validate_capture_egress(payload["evidence"])


@pytest.mark.parametrize("capable,required,expected", [
    ("True", "False", "matches"), ("True", "True", "differs"), ("True", None, "unknown"),
])
def test_transition_pmf_states(capable, required, expected):
    row = synthetic_row(1, pmfc=capable)
    row["wlan.rsn.akms.type"] = ["2", "8"]
    row["wlan.rsn.akms.oui"] = ["4012", "4012"]
    if required is None:
        row.pop("wlan.rsn.capabilities.mfpr")
    else:
        row["wlan.rsn.capabilities.mfpr"] = [required]
    result = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)
    checks = result["compact"]["assessment_context"]["technical_checks"]
    assert next(check for check in checks if check["rule_id"] == "pmf.personal_transition_base_bits")["status"] == expected


@pytest.mark.skipif(not os.environ.get("SECURE_WAVE_PRIORITY_CAPTURE"), reason="Private authorized capture not supplied")
def test_priority_capture_replay(tmp_path):
    path = Path(os.environ["SECURE_WAVE_PRIORITY_CAPTURE"])
    service = WifiEvidenceService()
    imported, targets = service.inspect_capture(path)
    target = targets[0]
    live, _ = service.inspect_capture(path, capture_context=dict(
        source="live_capture", target_bssid=target["bssid"], target_channel=target["channel"]))
    i = service.build_evidence(imported, target["bssid"], cancel=Event())
    l = service.build_evidence(live, target["bssid"], cancel=Event())
    assert i["compact"]["advertised_security"] == l["compact"]["advertised_security"]
    assert i["knowledge"] == l["knowledge"]
    assert i["compact"]["assessment_context"]["acquisition_source"] == "import_capture"
    assert l["compact"]["assessment_context"]["acquisition_source"] == "live_capture"
    assert l["compact"]["observations"]["frame_statistics"]["subtypes"] == {"Beacon": 223}
    features = l["compact"]["advertised_security"][0]["features"]
    assert features["rsn_version"]["value"] == 1
    assert features["pairwise_ciphers"]["value"][0]["name"] == "CCMP-128"
    assert {suite["name"] for suite in features["akm_suites"]["value"]} == {"PSK", "SAE"}
    assert features["pmf_capable"]["value"] is True and features["pmf_required"]["value"] is False
    assert {"wifi.pmf", "wifi.transition"} <= {item["knowledge_id"] for item in l["knowledge"]}
    legacy = {item["field_name"]: item["value"] for item in extract_capture(path)}
    assert legacy["pmf_capable"] is True and legacy["pmf_required"] is False
    assert l["compact"]["observations"]["negotiated_security"]["status"] == "unknown"
    assert {"password_strength", "firmware", "wps_pin_enabled"} <= {
        field for group in l["compact"]["missing_information"] for field in group["fields"]}
    saved = save_import(i, path, root=tmp_path)
    payload = json.loads((saved["folder"] / "ai_input.json").read_text())
    validate_ai_input(payload, require_context=True)
    assert payload == dict(evidence=i["compact"], knowledge=i["knowledge"])

    def transport(request, **kwargs):
        body = json.loads(request.data)
        assert json.loads(body["messages"][1]["content"]) == payload
        assert target["bssid"] not in request.data.decode()
        if target["ssid"]["value"]:
            assert target["ssid"]["value"] not in request.data.decode()
        doc = {"choices": [{"finish_reason": "stop", "message": {
            "content": json.dumps(response(payload))}}]}
        return io.BytesIO(json.dumps(doc).encode())

    settings = ProviderSettings(model="offline-audit", base_url="https://example.invalid/v1")
    configure_analyzer(CaptureOpenAIAnalyzer(settings, "synthetic-placeholder", transport=transport))
    try:
        assert analyze_saved(saved["folder"]) == "AI analysis completed"
        assert json.loads((saved["folder"] / "ai_output.json").read_text()) == response(payload)
    finally:
        reset_analyzer()


def test_model_can_disagree_with_a_matching_technical_check(payload):
    result = response(payload)
    result["rule_disagreements"] = [{
        "rule_id": "observe.pmf",
        "explanation": "The supplied bit establishes advertisement only; verify effective policy separately.",
        "evidence_refs": ["advertisement-1"],
        "knowledge_refs": ["wifi.pmf"],
    }]
    result["unknown_information"].append("It is unknown whether WPS PIN is enabled.")
    validate_ai_output(result, **payload)
    result["rule_disagreements"][0]["knowledge_refs"] = ["wifi.cipher"]
    with pytest.raises(ValueError, match="relevant knowledge"):
        validate_ai_output(result, **payload)
