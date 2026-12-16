"""Connected-only fallback, with simulated monitor restoration and no radio access."""
import json
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ai_core.egress import validate_capture_egress
from ai_core.input import validate_ai_input
from application.wifi_evidence import workflow
from application.wifi_evidence import library as history
from application.wifi_evidence.library import AssessmentLibrary, export_assessment
from application.wifi_evidence.storage import AssessmentStorage, FAILED_DIR
from collector.connected import ConnectedRequest
from collector.connected_nm import failed
from collector.pipeline import validate
from tests.wifi_evidence.fixtures import BSSID

REASON = "NO_EVIDENCE: no usable target Beacon across 3 monitor checks (USB RX deltas: 0, 0, 0). Main capture did not start."
SECRET = "fixture-only-secret"
USB = {"id": "wlxfixture", "bus": "USB"}
AP = SimpleNamespace(interface_id=USB["id"], ssid="Lab AP", bssid=BSSID, metadata={"frequency_mhz": 2462})


def verified():
    ipv4 = {"addresses": ["192.0.2.55/24"], "dns_servers": [], "gateway": None, "routes": [],
            "dhcp": "observed", "portal_advertised": False}
    ipv6 = dict(ipv4, addresses=[], dhcp="unknown")
    return {"status": "completed", "outcome": "verified",
            "link": {"bssid": BSSID, "protocol": "RSN", "akm": "PSK", "cipher": None, "pmf": None,
                     "stability": "held_during_sample"}, "network": {"ipv4": ipv4, "ipv6": ipv6}, "checks": []}


@pytest.mark.parametrize("kind", ["readiness", "main_empty", "processing"])
def test_verified_restoration_publishes_connected_only(tmp_path, monkeypatch, kind):
    spec = ConnectedRequest(SECRET)
    storage = AssessmentStorage(tmp_path / "config.json", default=tmp_path / "records", legacy=tmp_path / "legacy")
    messages = []

    def capture(self, adapter, ap, duration, path, cancel, progress):
        assert adapter is USB and spec.secret == SECRET
        self.restoration_confirmed = True
        progress("Checking monitor reception for the selected AP")
        if kind == "readiness":
            raise ValueError(REASON)
        path.write_bytes(b"" if kind == "main_empty" else b"invalid PCAP")

    def inspect(*args):
        assert kind == "processing"
        raise ValueError("Invalid PCAP/PCAPNG signature")

    def connect(adapter, ap, request, cancel):
        assert adapter is USB and request.take_secret() == SECRET
        assert not cancel.is_set()
        return verified()

    monkeypatch.setattr(workflow.LiveCapture, "run", capture)
    monkeypatch.setattr(workflow, "connect_usb", connect)
    monkeypatch.setattr(workflow.WifiEvidenceService, "inspect_capture", inspect)
    monkeypatch.setattr(workflow, "is_configured", lambda: False)
    result = workflow.assess(USB, AP, Event(), messages.append, root=storage.location, connected_request=spec, decide_partial=lambda _: "partial")
    assert any(message.startswith("Connecting selected USB") for message in messages)
    folder = result["folder"]
    assert folder.name.startswith("Lab_AP__Connected__")
    assert {item.name for item in folder.iterdir()} == {
        "full_evidence.json", "compact_evidence.json", "retrieved_knowledge.json", "ai_input.json", "manifest.json",
    }
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["passive_status"] == "unavailable"
    assert manifest["assessment_mode"] == "Connected"
    assert manifest["analysis_contract_version"] == "1.4.0"
    assert manifest["evidence_quality"]["status"] == "PARTIAL_EVIDENCE"
    if kind == "readiness":
        assert manifest["passive_failure"]["reason"] == REASON
    payload = json.loads((folder / "ai_input.json").read_text())
    validate_ai_input(payload, require_context=True)
    evidence = payload["evidence"]
    validate_capture_egress(evidence)
    assert not evidence["advertised_security"] and not evidence["observations"]["connection_events"]
    assert all(value is None for value in evidence["capture"].values())
    assert evidence["assessment_context"]["scope"] == "connected_only"
    assert evidence["connected"]["connected_security"]["akm"] == "PSK"
    assert BSSID not in json.dumps(payload) and SECRET not in json.dumps(payload)
    assert {entry["knowledge_id"] for entry in payload["knowledge"]} >= {
        "wifi.negotiated_connection", "evidence.connected_limits",
    }
    assert "wifi.pmf" not in {entry["knowledge_id"] for entry in payload["knowledge"]}
    validate(result["full"])
    assert "pcap" not in {record["kind"] for record in result["full"]["data_sources"]}
    records, warnings = AssessmentLibrary(storage).records()
    assert not warnings and records[0].mode == "Connected" and records[0].frames == 0
    archive_before = {p.name: p.read_bytes() for p in folder.iterdir()}
    share = export_assessment(folder, tmp_path / "share")
    export = json.loads((share / "manifest.json").read_text())
    assert export["assessment_mode"] == "Connected" and export["passive_status"] == "unavailable"
    assert "passive_failure" not in export and not list(share.glob("*.pcapng"))
    assert "passive_failure" not in json.loads((share / "full_evidence.json").read_text())["extensions"]
    assert archive_before == {p.name: p.read_bytes() for p in folder.iterdir()}
    if kind == "readiness":
        provider = Mock()
        provider.analyze.return_value = {
            "schema_version": "1.1.0", "analysis_status": "completed", "assessment_id": evidence["assessment_id"],
            "model": "fixture", "overall_risk": "INSUFFICIENT_EVIDENCE", "evidence_state": "INSUFFICIENT",
            "summary": "Only a local USB session was verified.", "findings": [], "positive_findings": [],
            "unknown_information": [], "limitations": [], "rule_disagreements": [],
        }
        monkeypatch.setattr(workflow, "is_configured", lambda: True)
        monkeypatch.setattr(history, "is_configured", lambda: True)
        monkeypatch.setattr(workflow, "get_analyzer", lambda: provider)
        assert AssessmentLibrary(storage).replay(folder)["played"]
        provider.analyze.assert_called_once_with(**payload)
        assert archive_before == {p.name: p.read_bytes() for p in folder.iterdir()}
    evidence["observations"]["frame_statistics"]["total_frames"] = 1
    with pytest.raises(ValueError, match="no passive observations"):
        validate_ai_input(payload, require_context=True)


@pytest.mark.parametrize("case", ["no_restoration", "user_cancel", "both_failed", "wrong_bssid", "passive"])
def test_unusable_attempts_keep_diagnostics_and_do_not_publish(tmp_path, monkeypatch, case):
    spec = None if case == "passive" else ConnectedRequest(SECRET)
    connected = failed("authentication_unconfirmed")
    if case == "wrong_bssid":
        connected = verified()
        connected["link"]["bssid"] = "02:00:00:00:00:02"
    connect = Mock(return_value=connected)
    monkeypatch.setattr(workflow, "connect_usb", connect)
    cancel = Event()

    def capture(self, adapter, ap, duration, path, cancel, progress):
        self.restoration_confirmed = case != "no_restoration"
        if case == "user_cancel":
            raise InterruptedError("Capture cancelled")
        raise ValueError(REASON)

    monkeypatch.setattr(workflow.LiveCapture, "run", capture)
    with pytest.raises((InterruptedError, ValueError)):
        workflow.assess(USB, AP, cancel, lambda _: None, root=tmp_path, connected_request=spec, decide_partial=lambda _: "partial")
    (folder,) = (tmp_path / FAILED_DIR).iterdir()
    assert folder.name.startswith(f'Lab_AP__{"Passive" if spec is None else "Connected"}__')
    reason = json.loads((folder / "failure.json").read_text())["reason"]
    if case in {"both_failed", "wrong_bssid"}:
        connect.assert_called_once()
        assert REASON in reason and "Connected evidence unavailable" in reason
        assert ("bssid_or_channel_mismatch" if case == "wrong_bssid" else "authentication_unconfirmed") in reason
    else:
        connect.assert_not_called()
    assert SECRET not in reason and not list(tmp_path.rglob("ai_input.json"))
    assert spec is None or not spec.secret
