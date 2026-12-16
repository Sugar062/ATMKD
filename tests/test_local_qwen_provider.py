import json
from pathlib import Path

import pytest

from ai_core.providers.local_qwen import training_compatible_payload


ROOT = Path(__file__).resolve().parents[1]


def replay_input():
    return json.loads((ROOT / ".local" / "integration-replay-check" / "ai_input.json").read_text(encoding="utf-8"))


def test_training_payload_matches_finetune_shape_and_keeps_evidence_ids():
    payload = replay_input()
    result = training_compatible_payload(payload["evidence"], payload["knowledge"])
    assert set(result) == {"evidence", "knowledge", "methodology"}
    assert result["evidence"]["scope"] == "advertised_wifi"
    assert [v["evidence_id"] for v in result["evidence"]["advertised_security"]] == [
        v["evidence_id"] for v in payload["evidence"]["advertised_security"]
    ]
    assert "wifi.wpa" not in {k["knowledge_id"] for k in result["knowledge"]}


def test_training_payload_rejects_connected_or_advanced_evidence():
    payload = replay_input()
    evidence = payload["evidence"]
    evidence["assessment_context"]["scope"] = "connected_only"
    with pytest.raises(ValueError, match="trained for advertisement-only"):
        training_compatible_payload(evidence, payload["knowledge"])
