"""Offline GUI/service smoke using an isolated DB and explicitly synthetic input."""
from __future__ import annotations

import dataclasses
import json
import sys
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import tkinter as tk
from secure_wave.collectors.information_elements import parse_rsn
from config.settings import settings
from core.edition_reports import export_report
from secure_wave.domain.models import AccessPoint, ScanResult
from secure_wave.normalization.evidence import snapshot_for
from tests.test_collectors_v02 import rsn


def pump(window, predicate, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        window.update()
        if predicate():
            return
        time.sleep(0.01)
    raise TimeoutError("GUI worker did not finish")


def main():
    output = ROOT / ".local" / "edition_smoke"
    output.mkdir(parents=True, exist_ok=True)
    import gui.main_window as main_window
    original = tk.Tk.__init__

    def hidden(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.withdraw()

    pages = []
    with patch.object(tk.Tk, "__init__", hidden), patch.object(main_window, "settings", dataclasses.replace(settings, db_path=output / "smoke.db")), patch("subprocess.run", side_effect=AssertionError("No subprocess permitted during offline smoke")):
        window = main_window.MainWindow()
        try:
            for name in main_window.NAV_ITEMS:
                window.show_page(name)
                window.update()
                pages.append(name)
            ap = AccessPoint("SYNTHETIC fixture - not a live network", "00:11:22:33:44:55", "synthetic", "Synthetic fixture", security=parse_rsn(rsn((8,), 0xc0)))
            window.scan_result = ScanResult(access_points=[ap], source_tool="Synthetic fixture", freshness="synthetic")
            window.show_page("Wi-Fi Scanner")
            scanner = window._pages["Wi-Fi Scanner"]
            scanner.refresh()
            scanner.table.selection_set("0")
            scanner.choose()
            assessment = window._pages["Security Assessment"]
            window.snapshot["synthetic"] = True
            assessment.assess()
            pump(window, lambda: window.result is not None and not assessment.worker.busy and not assessment.analysis_in_progress)
            assert len(assessment.table.get_children()) == 18
            assert window.result["configuration_risk"] is None
            assert window.result["assessment_status"] == "No Risk Findings Detected"
            window.show_page("Assessment History")
            assert window._pages["Assessment History"].table.get_children()
            bundle = window.service.repository.assessment(window.result["assessment_id"])
            for suffix in (".pdf", ".csv", ".json"):
                export_report(bundle, str(output / ("synthetic-assessment" + suffix)))
            summary = {"pages": pages, "gui_workflow": "synthetic selection -> rules worker -> SQLite -> history -> PDF/CSV/JSON", "rule_count": len(window.result["rules"]),
                       "risk": window.result["configuration_risk"], "status": window.result["assessment_status"], "network_calls": False,
                       "limitations": "Hidden Tk smoke and synthetic data; not a live API or user acceptance test."}
            (output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
            print(json.dumps(summary, indent=2))
        finally:
            window.destroy()


if __name__ == "__main__":
    main()
