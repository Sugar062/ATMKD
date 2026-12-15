"""Present a completed Assessment or a selected archived Assessment."""
import json
from tkinter import filedialog, messagebox, ttk

from application.wifi_evidence.library import assessment_mode, export_assessment
from gui.components import DocumentView, Page, text_dialog
from gui.folders import open_folder


def display_value(value):
    if isinstance(value, list) and all(isinstance(item, dict) and "name" in item for item in value):
        return ", ".join(item["name"] for item in value)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return ", ".join(value)
    return json.dumps(value, ensure_ascii=False)


class ResultsPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Assessment Results")
        self.button("Open Assessment Folder", self.open_folder)
        self.button("Export Assessment", self.export)
        self.button("Copy AI Input", self.copy_input)
        self.button("View AI Input", self.view_input)
        self.button("View History", lambda: app.show_page("Assessment History"))
        self.location = ttk.Label(self, wraplength=730)
        self.location.pack(anchor="w", padx=12)
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=12, pady=10)
        self.views = {}
        for key, title in [("summary", "Overview"), ("security", "Security Evidence"),
                           ("knowledge", "Retrieved Knowledge"), ("ai", "AI Analysis"), ("raw", "Raw JSON")]:
            self.views[key] = DocumentView(self.tabs)
            self.tabs.add(self.views[key], text=title)
        self.folder = None
        self.refresh()

    def refresh(self):
        selected = self.app.latest_assessment
        self.folder = selected["folder"] if selected else None
        for button in self.bar.winfo_children()[:4]:
            button.state(["!disabled" if self.folder else "disabled"])
        if not self.folder:
            self.location.configure(text="")
            for view in self.views.values():
                view.set([])
            self.status.set("Start an assessment in Wi-Fi Scanner or open a saved result from Assessment History.")
            return

        try:
            result = self.app.assessment_library.assessment(self.folder)
        except (OSError, ValueError, KeyError, TypeError):
            self.status.set("The selected Assessment could not be read.")
            for view in self.views.values():
                view.set([])
            return
        self.location.configure(text=f"Private output · {self.folder}")
        partial = result["manifest"].get("passive_status") == "unavailable"
        prefix = "Partial Assessment saved. Passive evidence unavailable." if partial else "Evidence Collection Completed."
        self.status.set(f'{prefix} AI Input Ready. {result["ai_status"]}.')
        target = result["full"]["target_network"]
        compact = result["compact"]
        frames = compact["observations"]["frame_statistics"]["total_frames"]
        quality = result["quality"]
        title = target["ssid"].get("value") or ("Hidden Network" if target["ssid"].get("status") == "hidden" else "Unknown SSID")
        summary = [
            (title, "title"),
            (f'Assessment Mode · {assessment_mode(result["manifest"], compact)}', "heading"),
            ("Passive capture unavailable · Connected evidence only" if partial else
             f"Channel {target.get('channel') or 'unknown'} · {frames} target frames · {quality.get('status', 'Unknown')}", "heading"),
            (f"Source · {result['manifest'].get('capture_source', 'Unknown').replace('_', ' ').title()}", "muted"),
            (quality.get("next_step", ""), "body"),
            ("Evidence limitations", "heading"),
            *((line, "muted") for line in compact.get("limitations", [])),
        ]
        if partial and (failure := result["manifest"].get("passive_failure")):
            summary.insert(3, (failure["reason"], "review"))
        self.views["summary"].set(summary)
        evidence = []
        for variant in compact["advertised_security"]:
            evidence.append((f"{variant['evidence_id']} · {variant['observation_count']} advertisements", "heading"))
            evidence.extend((f"{field.replace('_', ' ').title()} · {display_value(feature['value'])}", "body")
                            for field, feature in variant["features"].items() if feature["status"] == "known")
        evidence.append(("Missing or uncertain information", "heading"))
        evidence.extend((item, "review") for item in quality.get("missing", []))
        evidence.extend((item["reason"] + " · " + ", ".join(item["fields"]), "body")
                        for item in compact.get("missing_information", []))
        if compact.get("conflicting_evidence"):
            evidence.append(("Conflicting observations", "heading"))
            evidence.extend((item["field"] + " · " + ", ".join(item["variant_refs"]), "review")
                            for item in compact["conflicting_evidence"])
        if management := compact["observations"].get("advanced_passive"):
            evidence.append(("Observed management events", "heading"))
            counts = management["event_counts"]
            evidence.extend((role.replace("_", " ").title() + f" · {count}", "body")
                            for role, count in counts.items())
            if not counts:
                evidence.append(("No connection events observed in this capture window.", "muted"))
            evidence.append(("Negotiated security · Unknown", "review"))
            for event in compact["observations"]["connection_events"]:
                evidence.append((event["role"].replace("_", " ").title() + " · "
                                 + ", ".join(event["evidence_refs"]), "muted"))
                evidence.extend((field.replace("_", " ").title() + " · " + display_value(value["value"]), "body")
                                for field, value in event["features"].items() if value["status"] == "known")
            if management["advertisement_inconsistencies"]:
                evidence.append(("Observed request differs from sampled advertisements", "review"))
        if connected := compact.get("connected"):
            outcome = connected["outcome"].replace("_", " ")
            evidence.append((f'Connected Assessment · {connected["status"].title()} ({outcome})', "heading"))
            if link := connected["connected_security"]:
                evidence.append(("Selected BSSID verified on USB · connected-link", "body"))
                for field in ("authentication", "protocol", "akm", "cipher", "pmf", "stability"):
                    value = link[field]
                    evidence.append((f'{field.upper() if field in ("akm", "pmf") else field.title()} · '
                                     f'{display_value(value) if value is not None else "Unknown"}', "body"))
            else:
                evidence.append(("Passive evidence is available. Connected security was not verified.", "review"))
                self.status.set(f'Passive Evidence Collected. Connected Assessment incomplete ({outcome}). AI Input Ready.')
            if network := connected["network_configuration"]:
                evidence.append(("USB network configuration · connected-network", "heading"))
                for family in ("ipv4", "ipv6"):
                    config = network[family]
                    evidence.append((f'{family.upper()} · prefixes {config["prefix_lengths"] or "unknown"} · '
                                     f'DHCP {config["dhcp"]} · DNS {config["dns_count"] or "unknown"} · '
                                     f'gateway {config["gateway"]} · routes {config["route_count"]}', "body"))
                evidence.append((f'Captive portal · {network["captive_portal"]}', "body"))
                if connected["status"] == "incomplete" and not partial:
                    self.status.set(f'Connected Assessment incomplete ({outcome}). AI Input Ready.')
            checks = connected["verification"]
            evidence.append(("Authorized endpoint observations", "heading"))
            evidence.extend((f'{check["kind"].replace("_", " ").title()} · {check["observed"].replace("_", " ")} · '
                             f'{check["evidence_id"]}', "body") for check in checks)
            if not checks:
                evidence.append(("No endpoint checks were assessed.", "muted"))
        self.views["security"].set(evidence)
        knowledge = []
        for item in result["knowledge"]:
            knowledge.extend([(item["knowledge_id"], "heading"), (item["content"], "body")])
        self.views["knowledge"].set(knowledge or [("No Knowledge was saved for this assessment.", "muted")])

        output = result["ai_output"]
        ai = [(result["ai_status"], "heading")]
        if output:
            risk = output["overall_risk"]
            ai.append(("Insufficient evidence to rate risk" if risk == "INSUFFICIENT_EVIDENCE"
                       else f"Risk · {risk.title()}", "heading"))
            ai.append((output["summary"], "body"))
            for title, key in [("Risk findings", "findings"), ("Positive observations", "positive_findings")]:
                if output.get(key):
                    ai.append((title, "heading"))
                for finding in output.get(key, []):
                    ai.extend([(finding["observation"], "body"), (finding["reasoning"], "body"),
                               (finding["recommendation"], "body"),
                               (", ".join(finding["evidence_refs"] + finding["knowledge_refs"]), "muted")])
            for title, key in [("Missing information", "unknown_information"), ("Limitations", "limitations"),
                               ("Disagreements with technical checks", "rule_disagreements")]:
                if output.get(key):
                    ai.append((title, "heading"))
                    ai.extend((item if isinstance(item, str) else display_value(item), "body") for item in output[key])
        self.views["ai"].set(ai)
        self.views["raw"].set([
            ("Full Evidence", "heading"), (json.dumps(result["full"], ensure_ascii=False, indent=2), "body"),
            ("Compact Evidence", "heading"), (json.dumps(compact, ensure_ascii=False, indent=2), "body"),
            *([("AI Output", "heading"), (json.dumps(output, ensure_ascii=False, indent=2), "body")] if output else []),
        ])
        self.tabs.select(0)

    def input_text(self):
        return (self.folder / "ai_input.json").read_text(encoding="utf-8")

    def view_input(self):
        try:
            text_dialog(self, "AI Input", self.input_text())
        except OSError as exc:
            messagebox.showerror("AI Input", str(exc), parent=self)

    def copy_input(self):
        try:
            contents = self.input_text()
            self.clipboard_clear()
            self.clipboard_append(contents)
            self.status.set("Saved AI Input copied to the clipboard.")
        except (OSError, ValueError) as exc:
            messagebox.showerror("AI Input", str(exc), parent=self)

    def open_folder(self):
        try:
            open_folder(self.folder)
        except OSError as exc:
            messagebox.showerror("Assessment folder", str(exc), parent=self)

    def export(self):
        destination = filedialog.askdirectory(parent=self, title="Export anonymized JSON only")
        if destination:
            folder = self.folder
            self.run(lambda: export_assessment(folder, destination),
                     lambda path: messagebox.showinfo("Anonymized bundle", str(path), parent=self),
                     stage="Exporting saved anonymized JSON")
