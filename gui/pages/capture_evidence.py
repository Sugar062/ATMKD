"""Integrated PCAP assessment workflow using the shared application shell."""
from __future__ import annotations

import json
import platform
from uuid import uuid4
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path

from copy import deepcopy
from ai_core.analyzer import get_analyzer, is_configured
from ai_core.input import validate_ai_input
from application.wifi_evidence.service import WifiEvidenceService
from application.wifi_evidence.workflow import save_import
from collector.pipeline import anonymize
from collector.live import LiveCapture
from gui.components import Page
from processing.validate_ai_output import validate_ai_output


def _display(value):
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)


class CaptureEvidencePage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Import & Capture")
        self.service = WifiEvidenceService()
        self.assessment = None
        self.full_evidence = None
        self.compact = None
        self.knowledge = []
        self.built = None
        self.capture_path = None
        self.live = LiveCapture()
        self.quality = None
        self.knowledge_enabled = tk.BooleanVar(value=True)
        self.button("Import PCAP / PCAPNG", self.import_capture)
        self.button("Run AI Analysis", self.run_ai)
        self.button("Save Assessment", self.save_assessment)
        options = ttk.Frame(self)
        options.pack(fill="x", padx=12, pady=4)
        ttk.Button(options, text="Build Evidence", command=self.build_selected).pack(side="left", padx=3)
        ttk.Button(options, text="Export Anonymized Bundle", command=self.export_bundle).pack(side="left", padx=3)
        ttk.Button(options, text="Export Full JSON", command=self.export_evidence).pack(side="left", padx=3)
        ttk.Checkbutton(options, text="Retrieve Knowledge", variable=self.knowledge_enabled).pack(side="left", padx=8)
        ttk.Button(options, text="Manual / CSV Tools",
                   command=lambda: app.show_page("Security Assessment")).pack(side="right", padx=3)

        if platform.system() == "Linux":
            controls = ttk.LabelFrame(self, text="Live Capture — permitted target management metadata", padding=8)
            controls.pack(fill="x", padx=12, pady=6)
            self.live_target = tk.StringVar()
            ttk.Label(controls, textvariable=self.live_target, wraplength=950).pack(anchor="w")
            row = ttk.Frame(controls); row.pack(fill="x")
            ttk.Label(row, text="Duration (1–300s):").pack(side="left")
            self.duration = tk.StringVar(value="60")
            ttk.Spinbox(row, from_=1, to=300, textvariable=self.duration, width=6).pack(side="left", padx=4)
            ttk.Button(row, text="Select Adapter / AP", command=lambda: app.show_page("Wi-Fi Scanner")).pack(side="left", padx=4)
            ttk.Button(row, text="Start Capture", command=self.start_live).pack(side="left", padx=4)
            ttk.Button(row, text="Stop and Process", command=self.live.stop.set).pack(side="left", padx=4)
            ttk.Button(row, text="Cancel Operation", command=self.worker.cancel.set).pack(side="left", padx=4)
            self.refresh()
        else:
            ttk.Button(self, text="Cancel Import / Processing", command=self.worker.cancel.set).pack(anchor="w", padx=12)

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

    def refresh(self):
        if not hasattr(self, "live_target"):
            return
        ap, adapter = self.app.selected_ap, self.app.selected_adapter
        self.live_target.set(
            f"Adapter: {adapter['id']} | {adapter['description']} | {adapter.get('usb_id') or adapter['bus']} | "
            f"AP: {ap.ssid or 'Hidden SSID'} | {ap.bssid} | Channel: {ap.metadata.get('channel')}"
            if ap and adapter else "No target selected. Open Wi-Fi Scanner, refresh adapters, scan and select an AP."
        )

    def start_live(self):
        if not self.editable():
            return
        ap, adapter = self.app.selected_ap, self.app.selected_adapter
        try:
            duration = int(self.duration.get())
            if not 1 <= duration <= 300:
                raise ValueError()
        except ValueError:
            messagebox.showerror("Duration", "Enter a duration from 1 to 300 seconds.", parent=self)
            return
        if not ap or not adapter or adapter["bus"] != "USB":
            messagebox.showinfo("USB adapter required", "Select the permitted USB adapter and AP in Wi-Fi Scanner.", parent=self)
            return
        if not messagebox.askyesno("Confirm permitted passive capture",
                                  f"I have permission to assess {ap.ssid or 'Hidden SSID'} ({ap.bssid}).\n"
                                  f"Use USB {adapter['id']} / {adapter['description']} / {adapter.get('usb_id')}\n"
                                  f"on {ap.metadata.get('frequency_mhz')} MHz for at most {duration}s?\n"
                                  "This USB must be disconnected; keep Internet on the internal adapter.", parent=self):
            return
        folder = filedialog.askdirectory(parent=self, title="Choose private local capture folder (not a shared repository)")
        if not folder:
            return
        path = Path(folder) / ("capture_" + uuid4().hex + ".pcapng")
        context = {"source": "live_capture", "capture_profile": "advanced_passive", "target_bssid": ap.bssid,
                   "target_channel": ap.metadata.get("channel"), "frequency_mhz": ap.metadata.get("frequency_mhz"),
                   "requested_duration_seconds": duration}
        self._clear_evidence()
        self.capture_path = str(path)
        self.app.capture_status = "PREPARING"
        def collect():
            try:
                self.live.run(adapter, ap, duration, path, self.worker.cancel, self.worker.report)
                if self.worker.cancel.is_set():
                    raise InterruptedError("Capture processing cancelled")
                result = self.service.inspect_capture(path, cancel=self.worker.cancel, capture_context=context)
                if not any(item["bssid"] == ap.bssid.lower() for item in result[1]):
                    raise ValueError("NO_EVIDENCE: target AP not observed. Refresh scan; check adapter/channel.")
                return result
            finally:
                self.worker.report("Capture stopped; adapter restoration attempted; validating evidence")
        def loaded(result):
            self.app.capture_status = "CAPTURED"
            self._capture_loaded(result)
            for item in self.networks.get_children():
                if self.networks.item(item, "values")[0] == ap.bssid.lower():
                    self.networks.selection_set(item)
                    break
        def failed(exc):
            self.app.capture_status = "CANCELLED" if isinstance(exc, InterruptedError) else "ERROR / NO_EVIDENCE"
            self.status.set(str(exc))
            messagebox.showerror("Live capture ended", f"{exc}\nLocal file: {path}\nNo evidence was published. Check adapter state if restoration failed.", parent=self)
        self.run(collect, loaded, error=failed, stage="Preparing passive USB capture")

    def _clear_evidence(self):
        self.assessment = self.full_evidence = self.compact = self.quality = None
        self.knowledge = []
        self.built = None
        self.networks.delete(*self.networks.get_children())
        for label in self.views:
            self._set_view(label, "")

    def _set_view(self, name, content):
        view = self.views[name]
        view.configure(state="normal")
        view.delete("1.0", "end")
        view.insert("1.0", content)
        view.configure(state="disabled")

    def import_capture(self):
        if not self.editable():
            return
        path = filedialog.askopenfilename(
            parent=self, title="Import a permitted wireless capture",
            filetypes=[("Packet captures", "*.pcap *.pcapng"), ("All files", "*.*")],
        )
        if not path:
            return
        self.open_capture(path)

    def open_capture(self, path):
        self.capture_path = path
        self._clear_evidence()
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
                cancel=self.worker.cancel,
            ),
            self._evidence_built, stage="Building and validating Full and Compact Evidence",
        )

    def _evidence_built(self, result):
        self.built = result
        self.full_evidence = result["full"]
        self.compact = result["compact"]
        self.knowledge = result["knowledge"]
        self.quality = result["quality"]
        stats = result["size"]
        summary = {
            "assessment_id": self.compact["assessment_id"],
            "target": self.compact["target"],
            "network_information": self.full_evidence["target_network"],
            "security_information": self.full_evidence["advertised_security"],
            "evidence_quality": self.quality,
            "knowledge_ids": [item["knowledge_id"] for item in self.knowledge],
            "knowledge_json_bytes": len(_display(self.knowledge).encode("utf-8")),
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
            f"{self.quality['status']}. Compact JSON is {stats['compact_json_bytes']} bytes, "
            f"{stats['reduction_percent']}% smaller than Full Evidence. "
            + ("AI configured." if is_configured() else "AI Model Not Configured")
        )

    def save_assessment(self):
        if not self.built or not self.capture_path:
            messagebox.showinfo("Evidence required", "Build evidence for an AP first.", parent=self)
            return
        data, source = self.built, self.capture_path
        def complete(saved):
            self.app.latest_assessment = saved
            self.status.set("Assessment saved.")
            if not self.app.closing:
                self.app.show_page("Assessment Results")

        def failed(exc):
            detail = getattr(exc, "assessment_detail", str(exc))
            self.status.set(detail)
            if not self.app.closing and not isinstance(exc, InterruptedError):
                messagebox.showerror("Assessment not saved", detail, parent=self)

        self.run(lambda: save_import(data, source, cancel=self.worker.cancel), complete, error=failed,
                 stage="Saving private assessment")

    def run_ai(self):
        if not self.compact:
            messagebox.showinfo("Evidence required", "Import a capture and build evidence first.", parent=self)
            return

        def call():
            payload = dict(evidence=deepcopy(self.compact), knowledge=deepcopy(self.knowledge))
            validate_ai_input(payload, require_context=True)
            result = get_analyzer().analyze(**payload)
            validate_ai_output(result, **payload)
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

    def export_bundle(self):
        if not self.full_evidence or not self.editable():
            return
        folder = filedialog.askdirectory(parent=self, title="Export anonymized assessment bundle")
        if folder:
            full, enabled = deepcopy(self.full_evidence), self.knowledge_enabled.get()
            self.run(lambda: self.service.export_bundle(full, folder, knowledge_enabled=enabled),
                     lambda path: self.status.set(f"Anonymized assessment bundle saved: {path}"), stage="Exporting assessment bundle")
