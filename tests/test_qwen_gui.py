"""Run the existing Tk page against an offline, synthetic PCAPNG or synthetic Full Evidence."""
import dataclasses
import os
import threading
import time
import tkinter as tk
from unittest.mock import Mock

import pytest

from ai_core.analyzer import configure_analyzer, get_analyzer, reset_analyzer
from ai_core.providers.qwen import QwenAnalyzer, configure_default
from gui import main_window
from tests.wifi_evidence.fixtures import synthetic_assessment


@pytest.fixture
def page(tmp_path, monkeypatch):
    reset_analyzer()
    monkeypatch.setattr(main_window, "settings", dataclasses.replace(main_window.settings, db_path=tmp_path / "gui.db"))
    monkeypatch.setattr("tkinter.messagebox.showerror", Mock())
    monkeypatch.setattr("tkinter.messagebox.showinfo", Mock())
    try:
        window = main_window.MainWindow()
    except tk.TclError as error:
        pytest.skip(str(error))
    window.withdraw()
    window.show_page("Capture Evidence")
    try:
        yield window._pages["Capture Evidence"]
    finally:
        window.destroy()
        reset_analyzer()


def wait(page, condition, timeout=8):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        page.app.update()
        if not page.worker.busy and condition():
            return
        time.sleep(0.01)
    pytest.fail(page.status.get())


def test_toggle_cancel_and_preserve_review(page):
    assessment = synthetic_assessment()
    page._capture_loaded((assessment, assessment.access_points()))
    page.networks.selection_set("0")
    wait(page, lambda: page.compact)
    original = page.views["Evidence Review"].get("1.0", "end")
    assert page.knowledge
    page.retrieve.invoke()
    assert not page.knowledge
    page.run_ai()
    wait(page, lambda: "AI_NOT_CONFIGURED" in page.report.text.get("1.0", "end"))
    page.retrieve.invoke()
    assert page.knowledge
    thread_ids = []

    class Slow(QwenAnalyzer):
        def analyze_with_cancel(self, evidence, knowledge, cancel):
            thread_ids.append(threading.get_ident())
            assert cancel.wait(3)
            return super().analyze_with_cancel(evidence, knowledge, cancel)

    configure_analyzer(Slow())
    page.run_ai()
    page.cancel_ai.invoke()
    wait(page, lambda: "CANCELLED" in page.report.text.get("1.0", "end"))
    assert thread_ids[0] != threading.get_ident()
    assert page.views["Evidence Review"].get("1.0", "end") == original
    assert page.full_evidence and page.compact and page.knowledge


@pytest.mark.skipif(os.getenv("SWA_QWEN_E2E") != "1", reason="requires local Ollama, Qwen, Tk and TShark")
def test_real_pcapng_to_tk(page, monkeypatch, tmp_path):
    from scripts.create_demo_capture import write_demo

    # One fictional advertisement written to a temporary file. No network interface is used.
    path = tmp_path / "synthetic.pcapng"
    write_demo(path)
    monkeypatch.setenv("SWA_AI_PROVIDER", "qwen")
    configure_default()
    assert isinstance(get_analyzer(), QwenAnalyzer)
    monkeypatch.setattr("tkinter.filedialog.askopenfilename", lambda **kw: str(path))
    page.import_capture()
    wait(page, lambda: page.assessment, 40)
    assert len(page.networks.get_children()) == 1
    page.networks.selection_set("0")
    wait(page, lambda: page.compact)
    features = page.compact["advertised_security"][0]["features"]
    assert features["akm_suites"]["value"][0]["name"] == "SAE"
    assert features["pmf_required"]["value"] is True
    assert page.knowledge and "TestAP" not in str(page.compact)
    page.run_ai()
    assert page.worker.busy
    wait(page, lambda: True, 135)
    text = page.report.text.get("1.0", "end")
    assert page.tabs.select() == str(page.report)
    for label in ("qwen3-vl:2b", "Overall risk", "Schema and reference IDs validated", "Summary",
                  "Findings", "Positive findings", "Unknown information", "Limitations", page.compact["assessment_id"]):
        assert label in text, text
    assert get_analyzer().metrics["references_valid"]
    print(text[:450], get_analyzer().metrics)
