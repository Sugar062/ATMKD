"""Level 2 wire-format and evidence tests using synthetic management frames."""

import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
from threading import Event
from types import SimpleNamespace

import pytest

from ai_core.egress import validate_capture_egress
from ai_core.input import validate_ai_input
from application.wifi_evidence import workflow
from application.wifi_evidence.service import WifiEvidenceService
from collector.live import capture_args
from collector.management import management_event
from collector.passive_capture import StreamResult, reduce_stream
from collector.reader import PcapReader
from processing.validate_ai_output import validate_ai_output
from tests.wifi_evidence.fixtures import BSSID
from tests.wifi_evidence.passive_packets import (
    AP, BROADCAST, CLIENT, FIXED_AD, OTHER, SECRET, beacon, classic, frame, rsn, tag,
)


def send_to_ap(subtype, body):
    return frame(subtype, body, sender=CLIENT, receiver=AP)


def reduce(path, *frames):
    outcome = StreamResult()
    with path.open("wb") as handle:
        reduce_stream(io.BytesIO(classic(*frames)), handle, BSSID, outcome)
    return outcome


def extract(path):
    if not shutil.which("tshark"):
        pytest.skip("Offline TShark required")
    service = WifiEvidenceService()
    assessment, _ = service.inspect_capture(path, capture_context={
        "capture_profile": "advanced_passive", "source": "live_capture", "target_bssid": BSSID,
    })
    return service.build_evidence(assessment, BSSID)


def test_advanced_filter_never_matches_data_and_is_ap_scoped(monkeypatch, tmp_path):
    monkeypatch.setattr("collector.live.tool", lambda _: "dumpcap")
    args = capture_args("offline", BSSID, 60, tmp_path / "capture.pcapng", advanced=True)
    expression = args[args.index("-f") + 1]
    assert expression.startswith("type mgt and wlan[1]")
    assert f"and wlan addr3 {BSSID} and (wlan addr1 {BSSID} or wlan addr2 {BSSID})" in expression
    assert "wlan[24] = 8" in expression and "subtype reassoc-resp" in expression
    assert "duration:60" in args and "20000" in args


@pytest.mark.skipif(not shutil.which("tcpdump"), reason="Offline libpcap compiler required")
def test_filter_compiles_offline(tmp_path, monkeypatch):
    monkeypatch.setattr("collector.live.tool", lambda _: "dumpcap")
    path = tmp_path / "synthetic.pcap"
    path.write_bytes(classic(beacon()))
    # stdin avoids tcpdump's privilege drop needing access to pytest's directory.
    args = capture_args("offline", BSSID, 60, path, advanced=True)
    result = subprocess.run(["tcpdump", "-d", "-r", "-", args[args.index("-f") + 1]],
                            input=path.read_bytes(), capture_output=True, check=True)
    assert result.stdout


def test_reduction_omits_unscoped_protected_and_secret_data(tmp_path):
    path = tmp_path / "capture.pcapng"
    packets = [
        beacon(),
        frame(5, FIXED_AD + tag(0, b"TestAP") + rsn(pmkid=True) + tag(221, SECRET)),
        send_to_ap(11, struct.pack("<HHH", 3, 1, 0) + SECRET),
        send_to_ap(2, b"\x11\0\x0a\0" + OTHER + rsn(pmkid=True) + tag(0, SECRET)),
        frame(13, b"\x08\0\xba\xdd"),
        frame(13, b"\x04\x09" + SECRET),
        frame(13, b"\x08\0" + SECRET, flags=0x40),
        frame(12, b"\x02\0" + SECRET, receiver=BROADCAST),
        frame(12, b"\x02\0", sender=OTHER, receiver=CLIENT),
        frame(12, SECRET, target=OTHER),
        frame(0, SECRET, kind=8),
    ]
    result = reduce(path, *packets)
    assert result.retained == 6
    assert result.advertisements == 2
    data = path.read_bytes()
    for private in (SECRET, CLIENT, OTHER, b"P" * 16, b"\xba\xdd"):
        assert private not in data


def test_beacon_only_keeps_unknown_events_and_general_knowledge(tmp_path):
    path = tmp_path / "capture.pcapng"
    reduce(path, beacon())
    data = extract(path)
    evidence, knowledge = data["compact"], data["knowledge"]
    assert data["quality"]["status"] == "EVIDENCE_READY"
    assert evidence["observations"]["connection_status"] == "unknown"
    assert evidence["observations"]["negotiated_security"]["status"] == "unknown"
    assert not evidence["observations"]["advanced_passive"]["event_counts"]
    assert "evidence.advanced_management" not in {item["knowledge_id"] for item in knowledge}
    validate_ai_input(dict(evidence=evidence, knowledge=knowledge), require_context=True)
    validate_capture_egress(evidence)


def test_offline_management_end_to_end(tmp_path):
    path = tmp_path / "capture.pcapng"
    reduce(path, beacon(),
           frame(5, FIXED_AD + tag(0, b"TestAP") + tag(3, b"\x01") + rsn()),
           frame(11, struct.pack("<HHH", 0, 2, 13)),
           frame(11, struct.pack("<HHH", 3, 2, 76) + SECRET),
           send_to_ap(0, b"\x11\0\x0a\0" + rsn(8, bits=0)),
           frame(1, struct.pack("<HHH", 0x11, 0, 0xC001)),
           send_to_ap(2, b"\x11\0\x0a\0" + OTHER + rsn()),
           frame(3, struct.pack("<HHH", 0x11, 17, 0xC001)),
           frame(10, b"\x08\0"),
           frame(12, b"\x02\0"),
           frame(13, b"\x08\0\xba\xdd"))
    data = extract(path)
    evidence, knowledge = data["compact"], data["knowledge"]
    obs = evidence["observations"]
    summary = obs["advanced_passive"]
    by_role = {event["role"]: event["features"] for event in obs["connection_events"] if event["role"] != "authentication_response"}
    assert by_role["association_requested"]["akm_suites"]["value"][0]["name"] == "SAE"
    assert by_role["association_response"]["association_status"]["value"] == 0
    assert by_role["reassociation_response"]["reassociation_status"]["value"] == 17
    assert by_role["sa_query_observed"]["action_category"]["value"] == 8
    assert by_role["sa_query_observed"]["action_code"]["value"] == 0
    assert [event["status_code"] for event in summary["authentication_failures"]] == [13]
    assert {event["reason_code"] for event in summary["disconnect_events"]} == {2, 8}
    assert {item["field"] for item in summary["advertisement_inconsistencies"]} == {"akm_suites"}
    assert obs["frame_statistics"]["subtypes"]["Probe Response"] == 1
    assert obs["negotiated_security"]["status"] == "unknown"
    assert {"wifi.association_observations", "wifi.disconnect_observations", "evidence.advanced_management"} <= {
        item["knowledge_id"] for item in knowledge}
    wire = json.dumps(dict(evidence=evidence, knowledge=knowledge))
    assert BSSID not in wire and CLIENT.hex(":") not in wire and SECRET.decode() not in wire
    validate_ai_input(dict(evidence=evidence, knowledge=knowledge), require_context=True)
    validate_capture_egress(evidence)
    event = next(event for event in obs["connection_events"] if event["role"] == "association_response")
    finding = dict(id="management-1", category="management_event", observation="Status zero observed.",
                   reasoning="One response was observed.", recommendation="Keep negotiation unknown.",
                   evidence_refs=event["evidence_refs"], knowledge_refs=["wifi.association_observations"],
                   claim=dict(field="association_status", value=0))
    response = dict(schema_version="1.1.0", analysis_status="completed", assessment_id=evidence["assessment_id"],
                    model="offline-fixture", overall_risk="INSUFFICIENT_EVIDENCE", evidence_state="INSUFFICIENT",
                    summary="Limited management metadata.", findings=[], positive_findings=[finding],
                    unknown_information=[], limitations=[], rule_disagreements=[])
    validate_ai_output(response, evidence, knowledge)
    finding["claim"]["value"] = 17
    with pytest.raises(ValueError, match="observed fixed field"):
        validate_ai_output(response, evidence, knowledge)
    finding["claim"]["value"] = 0
    finding["reasoning"] = "Association response proves successful connection."
    # The model may report a zero status but cannot assert completed connection.
    with pytest.raises(ValueError, match="scope"):
        validate_ai_output(response, evidence, knowledge)


def test_malformed_unsupported_and_unpaired_events():
    ref = dict(source_id="capture-1", frame_number=12, time_epoch=123.0)
    row = {"wlan.ta": [BSSID], "wlan.fixed.auth.alg": ["invalid"]}
    event = management_event(row, 11, ref, BSSID, ["wlan.fixed.status_code"])
    assert event["features"]["authentication_method"]["reason"] == "malformed"
    assert event["features"]["authentication_response_status"]["reason"] == "unsupported"
    assert event["features"]["authentication_sequence"]["reason"] == "not_observed"
    assert management_event({"wlan.fc.protected": ["True"]}, 11, ref, BSSID, []) is None
    with pytest.raises(ValueError, match="Truncated"):
        reduce_stream(io.BytesIO(classic(beacon())[:-1]), io.BytesIO(), BSSID, StreamResult())


def test_level1_handoff_remains_valid():
    path = Path(__file__).parents[1] / "examples/ai_handoff/synthetic_transition_input.json"
    payload = json.loads(path.read_text())
    validate_ai_input(payload, require_context=True)
    validate_capture_egress(payload["evidence"])
    assert payload["evidence"]["assessment_context"]["contract_version"] == "1.1.0"


@pytest.mark.skipif(not shutil.which("dumpcap"), reason="Offline dumpcap pipeline requires Wireshark")
def test_dumpcap_accepts_offline_classic_stream_without_interface_access():
    proc = subprocess.run(["dumpcap", "-i", "-", "-P", "-w", "-", "-a", "duration:2",
                           "-a", "filesize:16384", "-c", "20000"],
                          input=classic(beacon()), capture_output=True, timeout=10, check=True)
    result = StreamResult()
    reduce_stream(io.BytesIO(proc.stdout), io.BytesIO(), BSSID, result)
    assert result.advertisements == 1


def test_import_projected_profile_without_changing_saved_capture(tmp_path):
    if not shutil.which("tshark"):
        pytest.skip("Offline TShark required")
    path = tmp_path / "capture.pcapng"
    reduce(path, beacon(), frame(12, b"\x02\0"))
    original = path.read_bytes()
    service = WifiEvidenceService()
    imported, _ = service.inspect_capture(path)
    evidence = service.build_evidence(imported, BSSID)["compact"]
    assert evidence["assessment_context"]["acquisition_source"] == "import_capture"
    assert evidence["assessment_context"]["contract_version"] == "1.2.0"
    assert evidence["observations"]["advanced_passive"]["disconnect_events"][0]["reason_code"] == 2
    assert path.read_bytes() == original


def test_level2_start_assessment_persists_exact_handoff(tmp_path, monkeypatch):
    if not shutil.which("tshark"):
        pytest.skip("Offline TShark required")

    def synthetic_capture(adapter, ap, duration, path, cancel, report):
        assert duration == 60
        reduce(path, beacon(), frame(12, b"\x02\0"))

    def refuse_provider():
        pytest.fail("Collection must not call a configured provider")

    monkeypatch.setattr(workflow.LiveCapture, "run", staticmethod(synthetic_capture))
    monkeypatch.setattr(workflow, "is_configured", lambda: True)
    monkeypatch.setattr(workflow, "get_analyzer", refuse_provider)
    ap = SimpleNamespace(bssid=BSSID, ssid="TestAP", interface_id="test-usb",
                         metadata={"frequency_mhz": 2412, "channel": 1})
    adapter = {"id": "test-usb", "bus": "USB"}
    result = workflow.assess(adapter, ap, Event(), lambda stage: None, root=tmp_path)
    folder = result["folder"]
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["analysis_contract_version"] == "1.2.0"
    assert manifest["capture_profile"] == "advanced_passive"
    assert {path.name for path in folder.iterdir()} == set(manifest["files"]) == {
        "capture.pcapng", "full_evidence.json", "compact_evidence.json",
        "retrieved_knowledge.json", "ai_input.json", "manifest.json",
    }
    wire = (folder / "ai_input.json").read_text()
    payload = json.loads(wire)
    assert payload["evidence"] == json.loads((folder / "compact_evidence.json").read_text())
    assert payload["knowledge"] == json.loads((folder / "retrieved_knowledge.json").read_text())
    assert payload["evidence"]["observations"]["advanced_passive"]["disconnect_events"]
    assert "TestAP" not in wire and BSSID not in wire and CLIENT.hex(":") not in wire
    validate_ai_input(payload, require_context=True)
    validate_capture_egress(payload["evidence"])
