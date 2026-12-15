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
from gui.components import DocumentView, Page
from knowledge_base.retriever import retrieve_knowledge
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
        self.options = ttk.Frame(self)
        self.options.pack(after=self.bar, fill="x", padx=12)
        self.retrieve = ttk.Checkbutton(self.options, text="Retrieve Knowledge", variable=self.knowledge_enabled,
                                        command=self._refresh_knowledge)
        self.retrieve.pack(side="left")
        self.cancel_ai = ttk.Button(self.options, text="Cancel AI", command=self.worker.cancel.set)
        self.cancel_ai.pack(side="right")
        self.cancel_ai.state(["disabled"])

        body = ttk.Panedwindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=12, pady=8)
        left = ttk.Frame(body)
        right = ttk.Frame(body)
        body.add(left, weight=1)
        body.add(right, weight=3)
        ttk.Label(left, text="Access points in capture", style="Section.TLabel").pack(anchor="w", padx=4, pady=4)
        self.networks = ttk.Treeview(left, columns=("bssid", "ssid", "channel"), show="headings", height=14,
                                    selectmode="browse")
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
        self.report = DocumentView(self.tabs)
        for label in ("Evidence Review", "Compact AI JSON", "Retrieved Knowledge", "Full Evidence"):
            frame = ttk.Frame(self.tabs)
            view = tk.Text(frame, wrap="word", font=("Consolas", 9), state="disabled")
            bar = ttk.Scrollbar(frame, command=view.yview)
            view.configure(yscrollcommand=bar.set)
            bar.pack(side="right", fill="y")
            view.pack(fill="both", expand=True)
            self.tabs.add(frame, text=label)
            self.views[label] = view
        self.tabs.insert(1, self.report, text="AI Analysis")
        self._clear_report()
        self.status.set("Import a permitted capture." if is_configured() else "AI Model Not Configured")

    def _clear_report(self):
        self.report.set([("Run AI Analysis to assess the selected evidence.", "muted")])
        self.tabs.select(0)

    def _refresh_knowledge(self):
        if self.compact:
            self.knowledge = retrieve_knowledge(self.compact, enabled=self.knowledge_enabled.get())
            self._set_view("Retrieved Knowledge", _display(self.knowledge))
            self._clear_report()
            self.status.set(f"Evidence ready. {len(self.knowledge)} knowledge notes selected.")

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
        self.knowledge = []
        self._clear_report()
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
        if not self.assessment or not self.networks.selection() or self.app.job_owner:
            return
        selection = self.networks.selection()[0]
        ap = self.assessment.access_points()[int(selection)]
        knowledge_enabled = self.knowledge_enabled.get()
        self.compact = self.full_evidence = None
        self.knowledge = []
        self._clear_report()
        for name in self.views:
            self._set_view(name, "")
        self.run(
            lambda: self.service.build_evidence(
                self.assessment, ap["bssid"], knowledge_enabled=knowledge_enabled,
            ),
            lambda data: self._evidence_built(data) if self.networks.selection() == (selection,)
            and self.knowledge_enabled.get() == knowledge_enabled else self.build_selected(),
            stage="Building and validating Full and Compact Evidence",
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

        analyzer = get_analyzer()
        selection = self.networks.selection()
        evidence, notes = self.compact, self.knowledge

        def call():
            args = (deepcopy(evidence), deepcopy(notes))
            cancellable = getattr(analyzer, "analyze_with_cancel", None)
            result = cancellable(*args, self.worker.cancel) if cancellable else analyzer.analyze(*args)
            validate_ai_output(result, evidence, notes)
            return result

        def finish(result):
            self.cancel_ai.state(["disabled"])
            self.retrieve.state(["!disabled"])
            if selection != self.networks.selection():
                self._clear_report()
                self.build_selected()
            elif result is not None:
                self._analysis_ready(result)
            else:
                self.report.set([("Analysis failed validation. Review the evidence and try again.", "risk")])

        stage = f"Running {getattr(analyzer, 'model', 'AI analysis')} with {len(notes)} knowledge notes…"
        if self.run(call, finish, error=lambda exc: finish(None), stage=stage):
            self.retrieve.state(["disabled"])
            if hasattr(analyzer, "analyze_with_cancel"):
                self.cancel_ai.state(["!disabled"])
            self.report.set([(stage, "heading")])
            self.tabs.select(self.report)

    def _analysis_ready(self, result):
        self.tabs.select(self.report)
        if result["analysis_status"] == "error":
            error = result["error"]
            self.report.set([(error["code"], "title"), (error["message"], "body"),
                             (result["assessment_id"], "muted")])
            self.status.set(error["message"])
            return
        parts = [(f"Overall risk · {result['overall_risk']}", "title"),
                 (f"{result['model']} · Completed · {len(self.knowledge)} knowledge notes", "muted"),
                 ("Schema and reference IDs validated. Verify technical claims before acting.", "review"),
                 ("Summary", "heading"), (result["summary"], "body"),
                 ("Check against Compact Evidence", "heading")]
        for variant in self.compact["advertised_security"]:
            facts = []
            for name in ("privacy", "akm_suites", "pairwise_ciphers", "pmf_capable", "pmf_required", "wps_advertisement"):
                feature = variant["features"].get(name)
                if feature:
                    value = feature["value"] if feature["status"] == "known" else feature["status"]
                    if isinstance(value, list):
                        value = [v.get("name", v) if isinstance(v, dict) else v for v in value]
                    facts.append(f"{name}={value}")
            parts.append((variant["evidence_id"] + " · " + " · ".join(facts), "muted"))
        if self.compact["conflicting_evidence"]:
            parts.append(("Collector reported conflicting evidence. Compare the variants before acting.", "review"))
        for key, label in (("findings", "Findings"), ("positive_findings", "Positive findings")):
            parts.append((label, "heading"))
            if not result[key]:
                parts.append(("None reported", "muted"))
            for item in result[key]:
                parts.extend([
                    (" · ".join(item[k] for k in ("id", "category", "severity") if k in item), "heading"),
                    (item["observation"], "body"), ("Technical reasoning", "muted"), (item["reasoning"], "body"),
                    ("Recommendation", "muted"), (item["recommendation"], "body"),
                    ("Evidence · " + (", ".join(item["evidence_refs"]) or "None cited"), "muted"),
                    ("Knowledge · " + (", ".join(item["knowledge_refs"]) or "None cited"), "muted"),
                ])
        for key, label in (("unknown_information", "Unknown information"), ("limitations", "Limitations")):
            parts.append((label, "heading"))
            parts.extend((v if isinstance(v, str) else _display(v), "body") for v in result[key])
        parts.append((result["assessment_id"], "muted"))
        self.report.set(parts)
        self.status.set("AI analysis completed. Schema and reference IDs validated. Technical review required.")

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
