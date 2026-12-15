"""Actual Tk widgets/queues plus synthetic HTTP. No user database or real calls."""
import dataclasses
import io
import json
import time
from unittest.mock import Mock

import pytest

from secure_wave.ai.provider import OpenAICompatible, ProviderSettings
from secure_wave.ai.prompt import ARRAY_KEYS
from secure_wave.application.presentation import comparison, overview, overall_result
from secure_wave.domain.models import AccessPoint
from secure_wave.normalization.evidence import snapshot_for
from tests.test_rules_v02 import evaluate


@pytest.fixture(scope="module")
def shared_window(tmp_path_factory):
    import tkinter as tk
    import gui.main_window as main
    original=tk.Tk.__init__
    def hidden(self,*a,**kw):original(self,*a,**kw);self.withdraw()
    # One Tcl interpreter per module avoids repeated Windows Tk library discovery.
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(tk.Tk,"__init__",hidden)
        patch.setattr(main,"settings",dataclasses.replace(main.settings,db_path=tmp_path_factory.mktemp("ui-root")/"ui.db"))
        try:w=main.MainWindow()
        except tk.TclError as exc:pytest.skip("Tk display unavailable: "+str(exc))
    yield w
    w.destroy()


@pytest.fixture
def window(shared_window,tmp_path,monkeypatch):
    from secure_wave.application.service import AnalyzerService
    from database.edition_repository import EditionRepository
    w=shared_window
    for widget in list(w._pages.values()):widget.destroy()
    w._pages={};w._current_page=None;w.job_owner=None
    w.service=AnalyzerService(EditionRepository(tmp_path/"ui.db"))
    w.snapshot=w.result=w.ai_analysis=w.scan_result=w.latest_assessment=None
    from application.wifi_evidence.storage import AssessmentStorage
    from application.wifi_evidence.library import AssessmentLibrary
    w.assessment_storage = AssessmentStorage(tmp_path/"config.json", default=tmp_path/"default",
                                             legacy=tmp_path/"legacy")
    w.assessment_library = AssessmentLibrary(w.assessment_storage)
    monkeypatch.setattr("secure_wave.ai.credentials.read_key",lambda slot:None)
    monkeypatch.setattr("gui.pages.settings.read_key",lambda slot:None)
    monkeypatch.setattr("gui.pages.settings.read_headers",lambda:{})
    monkeypatch.setattr("secure_wave.application.service.read_key",lambda slot:"synthetic-not-real")
    monkeypatch.setattr("secure_wave.application.service.read_headers",lambda:{})
    monkeypatch.setattr("tkinter.messagebox.showerror",lambda *a,**kw:None)
    monkeypatch.setattr("tkinter.messagebox.showwarning",lambda *a,**kw:None)
    monkeypatch.setattr("tkinter.messagebox.showinfo",lambda *a,**kw:None)
    yield w
    # Tk variables must be finalized on the Tk/main thread between isolated roots.
    import gc
    gc.collect()


def pump(window,predicate):
    deadline=time.monotonic()+8
    while time.monotonic()<deadline:
        window.update()
        if predicate():return
        time.sleep(.01)
    raise AssertionError("GUI worker did not finish")


def page(window):
    window.snapshot=snapshot_for(AccessPoint("SYNTHETIC Demo","00:11:22:33:44:55","test","Synthetic fixture",security={"protocol":"Open","cipher_summary":"NONE"}))
    window.snapshot["synthetic"]=True
    window.show_page("Security Assessment")
    return window._pages["Security Assessment"]


@pytest.mark.parametrize("ai_mode",["disabled","unconfigured","cancelled","success","error"])
def test_unified_analyze_saves_once_and_no_unwanted_calls(window,monkeypatch,ai_mode):
    p=page(window);transport=Mock()
    if ai_mode not in {"unconfigured","disabled"}:
        window.service.repository.save_settings(dataclasses.asdict(ProviderSettings(model="synthetic",api_protocol="responses")))
    p.include_ai.set(ai_mode!="disabled")
    monkeypatch.setattr(p,"confirm_ai_request",lambda payload,settings:ai_mode!="cancelled")
    def reply(request,**kwargs):
        if ai_mode=="error":raise TimeoutError()
        body=json.loads(request.data);payload=json.loads(body["input"][0]["content"][0]["text"])
        explanation={"summary":"Synthetic HTTP explanation, not a live provider result.",**{k:[] for k in ARRAY_KEYS},"rule_confirmations":[{"rule_id":r["rule_id"],"status":r["status"]} for r in payload["rules"]]}
        return io.BytesIO(json.dumps({"status":"completed","output":[{"type":"reasoning"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":json.dumps(explanation)}]}]}).encode())
    transport.side_effect=reply
    monkeypatch.setattr("secure_wave.application.service.OpenAICompatible",lambda config,key,custom_headers:OpenAICompatible(config,key,transport,custom_headers))
    p.analyze();p.analyze()  # A double click while running must not create a second job.
    pump(window,lambda:not p.analysis_in_progress and not p.worker.busy)
    assert len(window.service.repository.assessments())==1
    assert transport.call_count==(1 if ai_mode in {"success","error"} else 0)
    assert window.result["configuration_risk"]=="HIGH"
    bundle=window.service.repository.assessment(window.result["assessment_id"])
    assert bundle["ai_analyses"][-1]["status"]=={"success":"validated_structure","error":"failed","unconfigured":"unavailable","cancelled":"skipped","disabled":"skipped"}[ai_mode]
    visible=p.overview.text.get("1.0","end")
    assert "WIFI-OPEN-001" not in visible and "High Risk" in visible
    assert p.tabs.index(p.tabs.select())==0 and len(p.table.get_children())==18
    if ai_mode=="error":
        transport.side_effect=reply
        # Retry again fails in this fixture, but must retain the original assessment ID.
        original=window.result["assessment_id"];p.retry_ai();pump(window,lambda:not p.analysis_in_progress and not p.worker.busy)
        assert window.result["assessment_id"]==original and len(window.service.repository.assessments())==1 and transport.call_count==2


def test_pages_and_settings_basics(window):
    from gui.main_window import NAV_ITEMS
    assert NAV_ITEMS == ["Dashboard", "Wi-Fi Scanner", "Import & Capture",
                         "Assessment Results", "Assessment History", "Settings"]
    for name in NAV_ITEMS:window.show_page(name);window.update()
    settings=window._pages["Settings"]
    assert not settings.advanced_open
    settings.values["api_protocol"].set("Responses API");window.update()
    assert str(settings.controls["token_parameter"].cget("state"))=="disabled"


def test_history_export_uses_its_selected_record(window,monkeypatch,tmp_path):
    first_s,first_r=evaluate("WEP",cipher_summary="WEP")
    second_s,second_r=evaluate("OWE")
    repo=window.service.repository;repo.save_assessment(first_s,first_r);repo.save_assessment(second_s,second_r)
    window.result=second_r;window.snapshot=second_s
    window.show_page("Assessment History");history=window._pages["Assessment History"]
    history.table.selection_set(first_r["assessment_id"])
    out=tmp_path/"selected.json"
    monkeypatch.setattr("gui.pages.history.filedialog.asksaveasfilename",lambda **kw:str(out))
    history.export();pump(window,lambda:not history.worker.busy)
    assert json.loads(out.read_text())["result"]["assessment_id"]==first_r["assessment_id"]


def test_quick_advanced_compare_marks_scope_not_risk_change():
    a,ra=evaluate("WPA2-Personal")
    b,rb=evaluate("WPA2-Personal",mode="advanced")
    data=comparison({"snapshot":a,"result":ra},{"snapshot":b,"result":rb})
    assert not data["compatible_risk_summary"]
    assert any(row["change"]=="Scope Change" for row in data["rows"])
    assert not any(row["change"].startswith("Newly Detected Risks") for row in data["rows"])


def test_presentation_hardening_wps_and_incomplete_are_not_false_security():
    s,r=evaluate("WPA2-Personal",pmf_capable=False,pmf_required=False,wps_advertised=True)
    o=overview({"snapshot":s,"result":r,"ai_analyses":[]})
    assert not o["risks"] and o["improvements"] and o["observations"]
    assert o["result"]=="No Risk Findings Detected in Available Data"
    assert not any("WPS" in item["title"] for item in o["strengths"])
    s,r=evaluate()
    assert overall_result(r)=="Insufficient Evidence"


def test_comparison_shows_configuration_changes_even_with_same_status():
    a,ra=evaluate("WPA2-Personal",mode="advanced",password_min_length=12)
    b,rb=evaluate("WPA2-Personal",mode="advanced",password_min_length=16)
    data=comparison({"snapshot":a,"result":ra},{"snapshot":b,"result":rb})
    assert any(row["check"]=="Declared minimum passphrase length" and row["change"]=="Configuration Changes" for row in data["rows"])


def test_linux_scanner_capture_evidence_export_flow(window, monkeypatch, tmp_path):
    from types import SimpleNamespace
    from collector.linux import parse_scan
    from application.wifi_evidence.service import WifiEvidenceService
    from tests.test_linux_collector import SCAN
    from tests.wifi_evidence.fixtures import synthetic_row
    monkeypatch.setattr("gui.pages.scanner.platform.system", lambda: "Linux")
    adapter = {"id": "wlx123", "bus": "USB", "description": "Synthetic USB", "usb_id": "2357:010c"}
    monkeypatch.setattr("collector.linux.discover_adapters", lambda cancel=None: [adapter])
    result = parse_scan(SCAN, "wlx123"); result.interfaces = [adapter]
    monkeypatch.setattr("collector.linux.scan", lambda ident, cancel: result)
    window.selected_ap = window.selected_adapter = None
    window.show_page("Wi-Fi Scanner")
    scanner = window._pages["Wi-Fi Scanner"]
    scanner.load_adapters(); pump(window, lambda: not scanner.worker.busy)
    assert scanner.interface.get() == "wlx123 | USB | Synthetic USB"
    assert window.selected_adapter == adapter and window.scan_result == result
    scanner.scan(); pump(window, lambda: not scanner.worker.busy)
    scanner.query.set("Mạng"); window.update()
    assert len(scanner.table.get_children()) == 1
    scanner.sort("Channel")
    scanner.table.selection_set(scanner.table.get_children()[0]); scanner.choose()
    capture = window._pages["Import & Capture"]
    assert "2357:010c" in capture.live_target.get()
    row = synthetic_row(); row["wlan.fixed.beacon"] = ["100"]
    reader = SimpleNamespace(read=lambda *args, **kwargs: [row], version="synthetic", unsupported=[])
    capture.service = WifiEvidenceService(reader)
    def collect(adapter, target, duration, path, cancel, report):
        path.write_bytes(b"synthetic test only")
    monkeypatch.setattr(capture.live, "run", collect)
    monkeypatch.setattr("gui.pages.capture_evidence.messagebox.askyesno", lambda *a, **kw: True)
    monkeypatch.setattr("gui.pages.capture_evidence.filedialog.askdirectory", lambda **kw: str(tmp_path))
    capture.start_live()
    pump(window, lambda: capture.compact is not None and not capture.worker.busy)
    assert capture.quality["status"] == "EVIDENCE_READY"
    assert capture.full_evidence["extensions"]["collection"]["source"] == "live_capture"
    capture.run_ai(); pump(window, lambda: not capture.worker.busy)
    assert "AI_NOT_CONFIGURED" in capture.views["Evidence Review"].get("1.0", "end")
    capture.export_bundle(); pump(window, lambda: not capture.worker.busy)
    assert (tmp_path / capture.full_evidence["assessment_id"] / "manifest.json").exists()


def test_close_waits_for_worker_cleanup(window, monkeypatch):
    owner = Mock(); window.job_owner = owner; window.closing = False
    monkeypatch.setattr("tkinter.messagebox.askyesno", lambda *args, **kwargs: True)
    scheduled, destroyed = [], []
    monkeypatch.setattr(window, "after", lambda delay, call: scheduled.append(call))
    monkeypatch.setattr(window, "destroy", lambda: destroyed.append(True))
    window._close()
    owner.worker.cancel.set.assert_called_once()
    assert scheduled and not destroyed
    window.job_owner = None
    scheduled.pop()()
    assert destroyed
    window.closing = False

def test_saved_history_and_storage_controls(window, monkeypatch, tmp_path):
    from application.wifi_evidence.service import WifiEvidenceService
    from application.wifi_evidence.workflow import persist_assessment
    from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment

    window.show_page("Settings")
    page = window._pages["Settings"]
    destination = tmp_path / "new location"
    monkeypatch.setattr("gui.pages.settings.filedialog.askdirectory", lambda **kwargs: str(destination))
    page.browse_storage()
    assert page.storage_path.get() == str(destination)
    page.restore_storage()
    assert destination in window.assessment_storage.roots()

    archive = destination / "TestAP__2026-12-15_20-45-01__b1c2d3"
    archive.mkdir()
    data = WifiEvidenceService().build_evidence(synthetic_assessment(), BSSID)
    persist_assessment(data, archive, "capture.pcapng", lambda stage: None)
    window.show_page("Assessment History")
    history = window._pages["Assessment History"]
    assert history.capture_table.get_children() == (str(archive),)
    history.capture_query.set("no matching target")
    assert not history.capture_table.get_children()
    history.capture_query.set("test")
    history.capture_filter.set("NO_EVIDENCE")
    history.render_captures()
    assert not history.capture_table.get_children()
    history.capture_filter.set("All evidence statuses")
    history.sort_captures(4)
    history.capture_table.selection_set(str(archive))
    history.view_capture()
    assert window._current_page == "Assessment Results"
    results = window._pages["Assessment Results"]
    assert [results.tabs.tab(tab, "text") for tab in results.tabs.tabs()] == [
        "Overview", "Security Evidence", "Retrieved Knowledge", "AI Analysis", "Raw JSON"]
    results.copy_input()
    assert window.clipboard_get() == (archive / "ai_input.json").read_text()
    assert not (archive / "ai_output.json").exists()
