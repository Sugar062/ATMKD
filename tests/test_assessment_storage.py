"""Storage and archive tests without changing the user's Assessment directories."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import pytest

from ai_core.analyzer import configure_analyzer, reset_analyzer
from ai_core.interface import AIAnalyzer
from application.wifi_evidence.library import AssessmentLibrary, export_assessment
from application.wifi_evidence.service import WifiEvidenceService
from application.wifi_evidence.storage import AssessmentStorage, create_assessment_folder, documents_dir, safe_ssid
from application.wifi_evidence.workflow import persist_assessment
from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment, synthetic_row

NOW = datetime(2026, 12, 15, 20, 45, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize(("ssid", "hidden", "expected"), [
    ("P2P Study Coffee", False, "P2P_Study_Coffee"),
    ("Cà phê Huế", False, "Cà_phê_Huế"),
    ("WiFi ☕", False, "WiFi_☕"),
    ("AP:*?/\\#<>|", False, "AP"),
    ("../outside/../../home", False, "outside_home"),
    ("  ....  ", False, "Unknown_SSID"),
    ("", True, "Hidden_Network"),
    (None, False, "Unknown_SSID"),
    ("CON", False, "WiFi_CON"),
])
def test_folder_name(tmp_path, ssid, hidden, expected, monkeypatch):
    monkeypatch.setattr("application.wifi_evidence.storage.uuid4", lambda: type("UID", (), {"hex": "a8f21c000"})())
    folder = create_assessment_folder(tmp_path, ssid, hidden=hidden, now=NOW)
    stamp = NOW.astimezone().strftime("%Y-%m-%d_%H-%M-%S")
    assert folder.name == f"{expected}__Passive__{stamp}__a8f21c"
    assert folder.parent == tmp_path
    assert safe_ssid(ssid, hidden=hidden) == expected


def test_same_ssid_and_second_cannot_overwrite(tmp_path, monkeypatch):
    ids = iter(["aaaaaa", "aaaaaa", "bbbbbb"])
    monkeypatch.setattr("application.wifi_evidence.storage.uuid4", lambda: type("UID", (), {"hex": next(ids)})())
    first = create_assessment_folder(tmp_path, "same", now=NOW)
    marker = first / "manifest.json"
    marker.write_text("original")
    second = create_assessment_folder(tmp_path, "same", now=NOW)
    assert first != second
    assert marker.read_text() == "original"


def test_storage_settings_keep_previous_roots(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    xdg = tmp_path / "config/user-dirs.dirs"
    xdg.parent.mkdir()
    xdg.write_text('XDG_DOCUMENTS_DIR="$HOME/Tài liệu"\n', encoding="utf-8")
    assert documents_dir() == tmp_path / "home/Tài liệu"
    storage = AssessmentStorage()
    custom = tmp_path / "custom"
    assert storage.select(custom) == custom
    assert AssessmentStorage().location == custom
    assert storage.restore_default() == storage.default
    assert custom in AssessmentStorage().roots()
    blocked = tmp_path / "file"
    blocked.write_text("untouched")
    with pytest.raises(OSError):
        storage.select(blocked)
    assert storage.location == storage.default and blocked.read_text() == "untouched"


def snapshot(folder):
    return {item.name: hashlib.sha256(item.read_bytes()).hexdigest()
            for item in folder.iterdir() if item.is_file()}


def create_saved(folder):
    folder.mkdir(parents=True, exist_ok=True)
    data = WifiEvidenceService().build_evidence(
        synthetic_assessment([synthetic_row(1, pmfc="True")]), BSSID)
    (folder / "capture.pcapng").write_bytes(b"synthetic storage marker; never parsed")
    persist_assessment(data, folder, "capture.pcapng", lambda stage: None)
    return data


def test_read_uuid_and_named_assessments_and_export_without_rebuilding(tmp_path, monkeypatch):
    storage = AssessmentStorage(tmp_path / "config/storage.json", default=tmp_path / "default",
                                legacy=tmp_path / "legacy")
    library = AssessmentLibrary(storage)
    legacy = storage.legacy / "e511ed4f6ec54e33a168debfd1f76503"
    old = create_saved(legacy)
    payload_path = legacy / "ai_input.json"
    payload = json.loads(payload_path.read_text())
    payload["evidence"].pop("assessment_context")
    payload_path.write_text(json.dumps(payload))
    new = create_assessment_folder(storage.default, "TestAP", now=NOW)
    create_saved(new)
    unchanged = {path: snapshot(path) for path in (legacy, new)}
    monkeypatch.setattr("application.wifi_evidence.workflow.build_compact_evidence",
                        lambda *_: pytest.fail("History rebuilt archived evidence"))
    records, errors = library.records()
    assert not errors and {row.folder for row in records} == {legacy, new}
    older = next(record for record in records if record.folder == legacy)
    assert older.identity == old["compact"]["assessment_id"]
    assert older.frames == 1 and older.name == "TestAP"
    path = export_assessment(legacy, tmp_path / "export")
    output = json.loads((path / "full_evidence.json").read_text())
    assert output["target_network"]["bssid"] != BSSID
    assert not (path / "capture.pcapng").exists()
    assert {item: snapshot(item) for item in unchanged} == unchanged


def test_named_folder_replays_with_regular_interface_without_editing_history(tmp_path):
    storage = AssessmentStorage(tmp_path / "config/storage.json", default=tmp_path / "documents",
                                legacy=tmp_path / "legacy")
    library = AssessmentLibrary(storage)
    folder = create_assessment_folder(storage.default, "Cà phê", now=NOW)
    data = create_saved(folder)
    before = snapshot(folder)
    called = []

    class Provider(AIAnalyzer):
        def analyze(self, evidence, knowledge):
            called.append((evidence, knowledge))
            assert folder.name not in json.dumps(evidence, ensure_ascii=False)
            return dict(schema_version="1.0.0", analysis_status="completed",
                        assessment_id=evidence["assessment_id"], overall_risk="INSUFFICIENT_EVIDENCE",
                        model="offline-test", summary="The fixture leaves risk uncertain.", findings=[],
                        positive_findings=[], unknown_information=[], limitations=[])

    configure_analyzer(Provider())
    try:
        assert library.records()[0][0].risk == ""
        assert not called
        result = library.replay(folder)
        assert result["played"] and result["ai_output"]["assessment_id"] == data["compact"]["assessment_id"]
        assert len(called) == 1 and called[0] == (data["compact"], data["knowledge"])
        assert not library.records()[0][0].risk
        assert library.records()[0][0].ai_status == "AI analysis completed"
        assert snapshot(folder) == before
        with pytest.raises(ValueError, match="already has"):
            library.replay(folder)
    finally:
        reset_analyzer()
