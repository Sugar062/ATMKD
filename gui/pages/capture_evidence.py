"""Integrated PCAP assessment workflow using the shared application shell."""
from __future__ import annotations

import json
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path

from copy import deepcopy
from ai_core.analyzer import get_analyzer, is_configured
from application.wifi_evidence.service import WifiEvidenceService
from collector.pipeline import anonymize
from gui.components import Page
from processing.validate_ai_output import validate_ai_output


def _display(value):
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)


class CaptureEvidencePage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Capture Evidence and AI Analysis")
        self.service = WifiEvidenceService()
        self.assessment = None
        self.full_evidence = None
        self.compact = None
        self.knowledge = []
        self.capture_path = None
        self.knowledge_enabled = tk.BooleanVar(value=True)
        self.button("Import PCAP / PCAPNG", self.import_capture)
        self.button("Build Evidence", self.build_selected)
        self.button("Run AI Analysis", self.run_ai)
        self.button("Export Anonymized Full JSON", self.export_evidence)
        ttk.Checkbutton(self.bar, text="Retrieve Knowledge", variable=self.knowledge_enabled).pack(side="left", padx=8)

        body = ttk.Panedwindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=12, pady=8)
        left = ttk.Frame(body)
        right = ttk.Frame(body)
        body.add(left, weight=1)
        body.add(right, weight=3)
        ttk.Label(left, text="Access points in capture", style="Section.TLabel").pack(anchor="w", padx=4, pady=4)
        self.networks = ttk.Treeview(left, columns=("bssid", "ssid", "channel"), show="headings", height=14)
        for name, width in (("bssid", 145), ("ssid", 145), ("channel", 65)):
            self.networks.heading(name, text=name.upper())
            self.networks.column(name, width=width, minwidth=60)
        scroll = ttk.Scrollbar(left, orient="vertical", command=self.networks.yview)
        self.networks.configure(yscrollcommand=scroll.set)
        self.networks.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.networks.bind("<<TreeviewSelect>>", lambda event: self.build_selected())

        self.tabs = ttk.Notebook(right)
        self.tabs.pack(fill="both", expand=True)
        self.views = {}
        for label in ("Evidence Review", "Compact AI JSON", "Retrieved Knowledge", "Full Evidence"):
            frame = ttk.Frame(self.tabs)
            view = tk.Text(frame, wrap="word", font=("Consolas", 9), state="disabled")
            bar = ttk.Scrollbar(frame, command=view.yview)
            view.configure(yscrollcommand=bar.set)
            bar.pack(side="right", fill="y")
            view.pack(fill="both", expand=True)
            self.tabs.add(frame, text=label)
            self.views[label] = view
        self.status.set("Import a permitted capture." if is_configured() else "AI Model Not Configured")

    def _set_view(self, name, content):
        view = self.views[name]
        view.configure(state="normal")
        view.delete("1.0", "end")
        view.insert("1.0", content)
        view.configure(state="disabled")

    def import_capture(self):
        path = filedialog.askopenfilename(
            parent=self, title="Import a permitted wireless capture",
            filetypes=[("Packet captures", "*.pcap *.pcapng"), ("All files", "*.*")],
        )
        if not path:
            return
        self.capture_path = path
        self.assessment = self.full_evidence = self.compact = None
        self.networks.delete(*self.networks.get_children())
        self._set_view("Evidence Review", "")
        self._set_view("Compact AI JSON", "")
        self._set_view("Retrieved Knowledge", "")
        self._set_view("Full Evidence", "")
        self.run(lambda: self.service.inspect_capture(path, cancel=self.worker.cancel), self._capture_loaded,
                 stage="Reading allowlisted Wi-Fi metadata from the capture")

    def _capture_loaded(self, result):
        self.assessment, access_points = result
        for index, ap in enumerate(access_points):
            ssid = ap["ssid"].get("value") or ap["ssid"]["status"].title() + " SSID"
            self.networks.insert("", "end", iid=str(index), values=(ap["bssid"], ssid, ap.get("channel") or "Unknown"))
        self.status.set(
            f"Loaded {self.assessment.stats['total_frames']} frames and found {len(access_points)} AP advertisements. "
            "Select one AP to review."
        )

    def build_selected(self):
        if not self.assessment or not self.networks.selection():
            return
        selection = self.networks.selection()[0]
        ap = self.assessment.access_points()[int(selection)]
        knowledge_enabled = self.knowledge_enabled.get()
        self.run(
            lambda: self.service.build_evidence(
                self.assessment, ap["bssid"], knowledge_enabled=knowledge_enabled,
            ),
            self._evidence_built, stage="Building and validating Full and Compact Evidence",
        )

    def _evidence_built(self, result):
        self.full_evidence = result["full"]
        self.compact = result["compact"]
        self.knowledge = result["knowledge"]
        stats = result["size"]
        summary = {
            "assessment_id": self.compact["assessment_id"],
            "target": self.compact["target"],
            "capture_frames": self.compact["observations"]["frame_statistics"],
            "advertisement_variants": len(self.compact["advertised_security"]),
            "missing_information": self.compact["missing_information"],
            "conflicting_evidence": self.compact["conflicting_evidence"],
            "full_and_compact_size": stats,
            "note": "Passive advertisements are evidence of offered settings. They do not establish client negotiation.",
        }
        self._set_view("Evidence Review", _display(summary))
        self._set_view("Compact AI JSON", _display(self.compact))
        self._set_view("Retrieved Knowledge", _display(self.knowledge))
        self._set_view("Full Evidence", _display(self.full_evidence))
        self.status.set(
            f"Evidence ready. Compact JSON is {stats['compact_json_bytes']} bytes, "
            f"{stats['reduction_percent']}% smaller than Full Evidence. "
            + ("AI configured." if is_configured() else "AI Model Not Configured")
        )

    def run_ai(self):
        if not self.compact:
            messagebox.showinfo("Evidence required", "Import a capture and build evidence first.", parent=self)
            return

        def call():
            result = get_analyzer().analyze(deepcopy(self.compact), deepcopy(self.knowledge))
            validate_ai_output(result, self.compact, self.knowledge)
            return result

        self.run(call, self._analysis_ready, stage="Calling configured AI analyzer")

    def _analysis_ready(self, result):
        if result["analysis_status"] == "error":
            error = result["error"]
            self._set_view("Evidence Review", _display({
                "status": error["code"], "message": error["message"],
                "assessment_id": result.get("assessment_id"),
            }))
            self.status.set(error["message"])
            return
        self._set_view("Evidence Review", _display(result))
        self.status.set("AI analysis completed and output references validated.")

    def export_evidence(self):
        if not self.full_evidence:
            messagebox.showinfo("Evidence required", "Build evidence for an AP first.", parent=self)
            return
        path = filedialog.asksaveasfilename(
            parent=self, title="Save anonymized Full Evidence",
            defaultextension=".json", filetypes=[("JSON", "*.json")],
        )
        if not path:
            return
        safe = anonymize(self.full_evidence)
        Path(path).write_text(_display(safe), encoding="utf-8")
        self.status.set("Anonymized Full Evidence saved.")
