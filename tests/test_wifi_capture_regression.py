"""Optional regression against the permitted local capture kept outside Git."""
import json
import os
from pathlib import Path

import jsonschema
import pytest

from collector.pipeline import Assessment, anonymize, digest, validate
from collector.reader import PcapReader
from processing.compact_evidence import build_compact_evidence
from processing.validate_ai_output import validate_ai_output
from knowledge_base.retriever import retrieve_knowledge
from ai_core.analyzer import get_analyzer, reset_analyzer

CAPTURE = os.environ.get("COLLECTOR_TEST_CAPTURE")
pytestmark = pytest.mark.skipif(not CAPTURE, reason="Set COLLECTOR_TEST_CAPTURE to a locally permitted capture")


@pytest.fixture(scope="module")
def assessment():
    path = Path(CAPTURE)
    original_hash = digest(path)
    reader = PcapReader()
    instance = Assessment(reader.read(path), path, reader)
    yield instance, path, original_hash
    assert digest(path) == original_hash


def test_reference_capture_counts_and_selected_ap_features(assessment):
    instance, _, _ = assessment
    assert instance.stats["total_frames"] == 2825
    assert instance.stats["frame_types"] == {"Management": 2472, "Control": 257, "Data": 96, "Extension": 0}
    assert instance.stats["subtypes"] == {
        "Beacon": 2210, "Probe Response": 253, "Probe Request": 9, "ACK": 253,
        "RTS": 4, "Data": 78, "Null Data": 10, "QoS Null": 8,
    }
    assert len(instance.access_points()) == 13

    matching = []
    for ap in instance.access_points():
        full = instance.build(ap["bssid"])
        stats = full["frame_statistics"]["target_bssid"]
        if stats["total_frames"] == 464:
            variant = full["advertised_security"][0]["features"]
            matching.append((full, stats, variant))
    assert len(matching) == 1
    full, stats, features = matching[0]
    assert stats["subtypes"]["Beacon"] == 345
    assert stats["subtypes"]["Probe Response"] == 36
    assert stats["protected_frames"] == 75
    assert stats["retry_frames"] == 28
    assert features["group_cipher"]["value"][0]["name"] == "CCMP-128"
    assert features["pairwise_ciphers"]["value"][0]["name"] == "CCMP-128"
    assert {item["name"] for item in features["akm_suites"]["value"]} == {"PSK", "FT-PSK"}
    assert features["pmf_capable"]["value"] is False
    assert features["pmf_required"]["value"] is False
    assert features["wps_advertisement"]["value"] is True
    assert full["observed_connection_security"]["events"] == []


def test_every_ap_has_valid_full_compact_and_error_contracts(assessment):
    instance, _, _ = assessment
    compact_schema = json.loads(Path("contracts/compact_input.schema.json").read_text(encoding="utf-8"))
    for ap in instance.access_points():
        full = instance.build(ap["bssid"])
        validate(full)
        validate(anonymize(full))
        compact = build_compact_evidence(full)
        jsonschema.Draft202012Validator(compact_schema).validate(compact)
        knowledge = retrieve_knowledge(compact)
        result = get_analyzer().analyze(compact, knowledge)
        validate_ai_output(result, compact, knowledge)
        assert result["error"]["code"] == "AI_NOT_CONFIGURED"
    reset_analyzer()
