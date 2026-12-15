"""Most recent completed passive assessment, separate from manual capture tools."""
import json
import subprocess
from tkinter import filedialog, messagebox, ttk

from application.wifi_evidence.service import WifiEvidenceService
from gui.components import DocumentView, Page, text_dialog


class ResultsPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Assessment Results")
        self.button("View AI Input", self.view_input)
        self.button("Open Output Folder", self.open_folder)
        self.button("Export Assessment Bundle", self.export)
        self.location = ttk.Label(self, wraplength=730)
        self.location.pack(anchor="w", padx=12)
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=12, pady=10)
        self.views = {}
        for key, title in [("summary", "Overview"), ("full", "Full Evidence"),
                           ("compact", "Compact Evidence"), ("knowledge", "Retrieved Knowledge")]:
            self.views[key] = DocumentView(self.tabs)
            self.tabs.add(self.views[key], text=title)
        self.refresh()

    def refresh(self):
        result = self.app.latest_assessment
        for button in self.bar.winfo_children():
            button.state(["!disabled" if result else "disabled"])
        if not result:
            self.status.set("Select an AP in Wi-Fi Scanner and start an assessment.")
            return
        self.folder = result["folder"]
        self.location.configure(text=f"Private output · {self.folder}")
        self.status.set("Evidence Collection Completed. AI Input Ready. " + result["ai_status"] + ".")
        target = result["full"]["target_network"]
        compact = result["compact"]
        frames = compact["observations"]["frame_statistics"]["total_frames"]
        quality = result["quality"]
        parts = [
            (f"{target['ssid']['value'] or 'Hidden SSID'}  ·  {target['bssid']}", "title"),
            (f"Channel {target['channel']}  ·  {frames} target frames  ·  {quality['status']}", "heading"),
            (quality["next_step"], "body"),
            ("Observed security features", "heading"),
        ]
        for variant in compact["advertised_security"]:
            parts.append((f"{variant['evidence_id']} · {variant['observation_count']} advertisements", "muted"))
            for field, feature in variant["features"].items():
                if feature["status"] == "known":
                    parts.append((f"{field}  ·  {json.dumps(feature['value'], ensure_ascii=False)}", "body"))
        parts.append(("Missing or uncertain information", "heading"))
        for item in quality["missing"]:
            parts.append((item, "review"))
        for item in compact["missing_information"]:
            parts.append((item["reason"] + " · " + ", ".join(item["fields"]), "body"))
        parts.append(("Evidence limitations", "heading"))
        parts.extend((line, "muted") for line in compact["limitations"])
        self.views["summary"].set(parts)
        for key in ("full", "compact", "knowledge"):
            self.views[key].set([(json.dumps(result[key], ensure_ascii=False, indent=2), "body")])
        self.tabs.select(0)

    def view_input(self):
        try:
            text_dialog(self, "AI Input", (self.folder / "ai_input.json").read_text(encoding="utf-8"))
        except OSError as exc:
            messagebox.showerror("AI Input", str(exc), parent=self)

    def open_folder(self):
        try:
            subprocess.Popen(["xdg-open", str(self.folder)])
        except OSError as exc:
            messagebox.showerror("Output folder", str(exc), parent=self)

    def export(self):
        folder = filedialog.askdirectory(parent=self, title="Export anonymized JSON only")
        if folder:
            full = self.app.latest_assessment["full"]
            self.run(lambda: WifiEvidenceService().export_bundle(full, folder),
                     lambda path: messagebox.showinfo("Anonymized bundle", str(path), parent=self),
                     stage="Exporting anonymized JSON")
