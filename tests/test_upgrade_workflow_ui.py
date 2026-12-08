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
    w.snapshot=w.result=w.ai_analysis=w.scan_result=None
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


def test_six_pages_and_settings_basics(window):
    from gui.main_window import NAV_ITEMS
    assert len(NAV_ITEMS)==6 and "Data Import" not in NAV_ITEMS and "Reports" not in NAV_ITEMS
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
