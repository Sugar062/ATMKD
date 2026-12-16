"""Offline workflow tests. No adapter, model or real network is used."""
import json
import shutil
import subprocess
import threading
import time
from unittest.mock import Mock

import pytest

from application.wifi_evidence import workflow
from application.wifi_evidence.library import AssessmentLibrary
from application.wifi_evidence.storage import AssessmentStorage, FAILED_DIR, STAGING_DIR
from collector import linux
from tests.test_linux_collector import SCAN
from tests.wifi_evidence.fixtures import synthetic_row

USB = dict(id="wlx123", description="Lab", bus="USB")
AP = linux.parse_scan(SCAN, USB["id"]).access_points[0]


def capture(adapter, ap, duration, path, cancel, report):
    report("CAPTURING: test")
    path.write_bytes(b"offline fixture")


@pytest.fixture
def offline(monkeypatch, tmp_path):
    monkeypatch.setattr(workflow.LiveCapture, "run", staticmethod(capture))
    monkeypatch.setattr(workflow, "is_configured", lambda: False)
    reader = Mock(version="test", unsupported=[])
    reader.read.return_value = [synthetic_row(), synthetic_row(2)]
    monkeypatch.setattr("application.wifi_evidence.service.PcapReader", lambda: reader)
    return reader


def test_private_run_and_replay(offline, tmp_path, monkeypatch):
    stages = []
    result = workflow.assess(USB, AP, threading.Event(), stages.append, root=tmp_path)
    folder = result["folder"]
    assert stages == ["Preparing Capture", "Collecting Evidence · test", "Extracting Security Features",
                      "Building Compact Evidence", "Retrieving Knowledge", "Validating assessment output...", "Saving Assessment files",
                      "Checking Assessment files", "Publishing Assessment", "AI Input Ready"]
    assert result["ai_status"] == "AI Model Not Configured"
    assert folder.stat().st_mode & 0o777 == 0o700
    def read(name):
        return json.loads((folder / name).read_text(encoding="utf-8"))
    expected = {"capture.pcapng", "full_evidence.json", "compact_evidence.json",
                "retrieved_knowledge.json", "ai_input.json", "manifest.json"}
    assert {p.name for p in folder.iterdir()} == set(read("manifest.json")["files"]) == expected
    payload = read("ai_input.json")
    assert payload == dict(evidence=read("compact_evidence.json"), knowledge=read("retrieved_knowledge.json"))
    assert payload["knowledge"] and payload["evidence"]["observations"]["frame_statistics"]["total_frames"] == 2
    provider = Mock()
    monkeypatch.setattr(workflow, "get_analyzer", lambda: provider)
    provider.analyze.return_value = dict(schema_version="1.0.0", assessment_id=result["full"]["assessment_id"],
        analysis_status="completed", model="test", overall_risk="INSUFFICIENT_EVIDENCE", summary="test",
        findings=[], positive_findings=[], unknown_information=[], limitations=[])
    assert workflow.analyze_saved(folder) == "AI Model Not Configured"
    provider.analyze.assert_not_called()
    monkeypatch.setattr(workflow, "is_configured", lambda: True)
    assert workflow.analyze_saved(folder) == "AI analysis completed"
    assert "ai_output.json" in read("manifest.json")["files"]
    provider.analyze.assert_called_once_with(**payload)
    assert read("ai_output.json") == provider.analyze.return_value
    provider.analyze.side_effect = RuntimeError("private")
    second = workflow.assess(USB, AP, threading.Event(), stages.append, root=tmp_path)
    assert second["folder"] != folder and second["ai_status"] == "AI Input Ready"
    # New dataset collection does not invoke a configured provider.
    provider.analyze.assert_called_once_with(**payload)
    assert workflow.analyze_saved(second["folder"]) == "AI analysis failed: private"
    assert json.loads((second["folder"] / "manifest.json").read_text())["ai_error"] == "private"
    assert not (second["folder"] / "ai_output.json").exists()
    assert (second["folder"] / "ai_input.json").exists()


@pytest.mark.parametrize("failure", ["wrong_ap", "cancel", "capture", "schema", "tshark"])
def test_no_publication_on_failure(offline, tmp_path, monkeypatch, failure):
    cancel = threading.Event()
    if failure == "wrong_ap":
        offline.read.return_value[0]["wlan.bssid"] = ["02:00:00:00:00:01"]
        offline.read.return_value = offline.read.return_value[:1]
    elif failure == "capture":
        monkeypatch.setattr(workflow.LiveCapture, "run", Mock(side_effect=RuntimeError("restore failed")))
    elif failure == "schema":
        monkeypatch.setattr("application.wifi_evidence.service.build_compact_evidence", lambda full: {})
    elif failure == "tshark":
        offline.read.side_effect = RuntimeError("TShark could not read fixture")
    else:
        cancel.set()
    from jsonschema import ValidationError
    with pytest.raises((InterruptedError, ValueError, RuntimeError, ValidationError)):
        workflow.assess(USB, AP, cancel, lambda text: None, root=tmp_path)
    (diagnostic,) = tmp_path.rglob("*.json")
    assert diagnostic.name == "failure.json" and diagnostic.parent.parent == tmp_path / FAILED_DIR
    failure_record = json.loads(diagnostic.read_text())
    assert failure_record["status"] == ("cancelled" if failure == "cancel" else "failed")
    assert failure_record["reason"]
    assert not list((tmp_path / STAGING_DIR).iterdir())


def test_failed_readiness_archives_measured_rx_diagnostic(offline, tmp_path, monkeypatch):
    from collector.usb_session import ReceptionUnavailable

    monkeypatch.setattr(workflow.LiveCapture, "run", Mock(side_effect=ReceptionUnavailable([0, 0, 0])))
    with pytest.raises(ReceptionUnavailable):
        workflow.assess(USB, AP, threading.Event(), lambda text: None, root=tmp_path)
    (diagnostic,) = tmp_path.rglob("failure.json")
    record = json.loads(diagnostic.read_text())
    assert record["usb_reception"] == {"outcome": "rx_silent", "rx_deltas": [0, 0, 0]}
    assert {path.name for path in diagnostic.parent.iterdir()} == {"failure.json"}
    assert not list(tmp_path.rglob("ai_input.json"))


@pytest.mark.parametrize("header_only", [False, True])
def test_empty_capture_is_archived_without_ai_input(tmp_path, monkeypatch, header_only):
    import io
    from collector.passive_capture import StreamResult, reduce_stream
    from tests.wifi_evidence.passive_packets import classic

    def empty_capture(adapter, ap, duration, path, cancel, report):
        with path.open("wb") as handle:
            if header_only:
                reduce_stream(io.BytesIO(classic()), handle, ap.bssid, StreamResult())

    monkeypatch.setattr(workflow.LiveCapture, "run", staticmethod(empty_capture))
    if header_only and not shutil.which("tshark"):
        pytest.skip("TShark required for the header-only PCAPNG fixture")
    with pytest.raises(ValueError, match="NO_EVIDENCE") as exc:
        workflow.assess(USB, AP, threading.Event(), lambda stage: None, root=tmp_path)
    assert "Extracting Security Features" in exc.value.assessment_detail
    (attempt,) = (tmp_path / FAILED_DIR).iterdir()
    assert {path.name for path in attempt.iterdir()} == {"capture.pcapng", "failure.json"}
    assert bool((attempt / "capture.pcapng").stat().st_size) is header_only


def test_staging_invisible_until_publish_and_old_data_unchanged(offline, tmp_path, monkeypatch):
    import hashlib
    storage = AssessmentStorage(tmp_path / "cfg.json", default=tmp_path / "Assessments", legacy=tmp_path / "Legacy")
    library = AssessmentLibrary(storage)
    root = storage.location
    first = workflow.assess(USB, AP, threading.Event(), lambda stage: None, root=root)["folder"]
    old_hashes = {path: hashlib.sha256(path.read_bytes()).digest() for path in first.iterdir()}
    observed = []

    def progress(stage):
        if stage == "Checking Assessment files":
            (staged,) = (root / STAGING_DIR).iterdir()
            assert len(list(staged.iterdir())) == 6
            assert [record.folder for record in library.records()[0]] == [first]
            observed.append(staged.name)

    result = workflow.assess(USB, AP, threading.Event(), progress, root=root)
    assert observed == [result["folder"].name]
    assert {record.folder for record in library.records()[0]} == {first, result["folder"]}
    assert {path: hashlib.sha256(path.read_bytes()).digest() for path in first.iterdir()} == old_hashes

    def cancel_at_publish(stage):
        if stage == "Checking Assessment files":
            cancel.set()

    cancel = threading.Event()
    with pytest.raises(InterruptedError):
        workflow.assess(USB, AP, cancel, cancel_at_publish, root=root)
    (attempt,) = (root / FAILED_DIR).iterdir()
    assert (attempt / "manifest.json").exists()
    assert {record.folder for record in library.records()[0]} == {first, result["folder"]}
    assert {path: hashlib.sha256(path.read_bytes()).digest() for path in first.iterdir()} == old_hashes


def test_write_failure_preserves_partial_staging_and_reason(offline, tmp_path, monkeypatch):
    write = workflow.write_json

    def interrupted_write(path, value):
        if path.name == "compact_evidence.json":
            raise OSError("simulated write failure")
        return write(path, value)

    monkeypatch.setattr(workflow, "write_json", interrupted_write)
    with pytest.raises(OSError, match="simulated write failure"):
        workflow.assess(USB, AP, threading.Event(), lambda stage: None, root=tmp_path)
    (attempt,) = (tmp_path / FAILED_DIR).iterdir()
    assert {path.name for path in attempt.iterdir()} == {"capture.pcapng", "full_evidence.json", "failure.json"}
    assert json.loads((attempt / "failure.json").read_text())["stage"] == "Saving Assessment files"
    assert not list((tmp_path / STAGING_DIR).iterdir())


@pytest.mark.skipif(not (shutil.which("text2pcap") and shutil.which("tshark")), reason="Wireshark tools required")
def test_tk_scanner_to_results_with_offline_beacon(monkeypatch, tmp_path):
    import tkinter as tk
    from gui import main_window
    from gui.pages import scanner

    def offline_beacon(adapter, ap, duration, path, cancel, report):
        # One synthetic 802.11 Beacon for TestAP, never transmitted.
        frame = bytes.fromhex("80000000 ffffffffffff 021122334455 021122334455 0000 "
                              "0000000000000000 6400 0100 0006546573744150 030101")
        from tests.wifi_evidence.passive_packets import RADIO
        frame=RADIO+frame  # Live Monitor captures carry frequency provenance.
        subprocess.run(["text2pcap", "-q", "-l", "127", "-", str(path)],
                       input="0000 " + frame.hex(" ") + "\n", text=True, check=True)

    monkeypatch.setattr(workflow.LiveCapture, "run", staticmethod(offline_beacon))
    monkeypatch.setattr(workflow, "is_configured", lambda: False)
    monkeypatch.setattr(scanner, "assess", lambda *args: workflow.assess(*args, root=tmp_path))
    monkeypatch.setattr(main_window, "EditionRepository", Mock())
    monkeypatch.setattr(main_window.platform, "system", lambda: "Linux")
    monkeypatch.setattr(linux, "discover_adapters", lambda cancel: [dict(USB, bus="Internal", id="int"), USB])
    monkeypatch.setattr(linux, "tool", lambda name: name)
    command = Mock(return_value=SCAN)
    monkeypatch.setattr(linux, "execute", command)
    monkeypatch.setattr(scanner, "assessment_dialog", lambda *args: (60, None))
    errors = []
    monkeypatch.setattr(scanner.messagebox, "showerror", lambda title, msg, **kw: errors.append(msg))
    try:
        app = main_window.MainWindow()
    except tk.TclError as exc:
        if "display" in str(exc):
            pytest.skip("Tk display required")
        raise
    app.withdraw()
    def wait():
        deadline = time.monotonic() + 15
        app.update()
        while app.job_owner and time.monotonic() < deadline:
            time.sleep(.02)
            app.update()
        assert not errors and not app.job_owner, errors
    try:
        wait()
        assert command.call_args.args[0][-3:] == ["wlx123", "--rescan", "yes"]
        page = app._pages["Wi-Fi Scanner"]
        page.table.selection_set("0")
        page.start_assessment()
        wait()
        assert app._current_page == "Assessment Results"
        assert "1 target frames" in app._pages[app._current_page].views["summary"].text.get("1.0", "end")
        results = app._pages["Assessment Results"]
        assert results.status.get() == "Evidence Collection Completed. AI Input Ready. AI Model Not Configured."
        saved = (app.latest_assessment["folder"] / "ai_input.json").read_text(encoding="utf-8")
        dialog = Mock()
        monkeypatch.setattr("gui.pages.results.text_dialog", dialog)
        results.view_input()
        assert dialog.call_args.args[2] == saved
        shared = tmp_path / "share"
        monkeypatch.setattr("gui.pages.results.filedialog.askdirectory", lambda **kwargs: str(shared))
        monkeypatch.setattr(scanner.messagebox, "showinfo", Mock())
        results.export()
        wait()
        bundle = next(shared.iterdir())
        assert not list(bundle.glob("*.pcapng"))
        assert json.loads((bundle / "manifest.json").read_text())["anonymized"]
        for file in bundle.iterdir():
            contents = file.read_text(encoding="utf-8")
            assert AP.bssid not in contents and "TestAP" not in contents
        app.show_page("Wi-Fi Scanner")
        for adapters in [[dict(USB, bus="Internal")], [USB, dict(USB, id="usb2")]]:
            monkeypatch.setattr(linux, "discover_adapters", lambda cancel: adapters)
            page.load_adapters()
            wait()
            assert not page.table.get_children() and app.selected_adapter is None
            assert command.call_count == 1
    finally:
        app.destroy()
