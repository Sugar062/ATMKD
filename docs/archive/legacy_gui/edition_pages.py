"""Functional AI Edition pages, reusing the upstream Tkinter window and palette.

GUI only selects data and renders results. Services/parsers/SQL live elsewhere.
"""
from __future__ import annotations

import copy
import csv
import json
import tkinter as tk
from dataclasses import asdict
from tkinter import filedialog, messagebox, simpledialog, ttk

from ai.credentials import delete_key, read_key, store_key
from ai.prompt import build_payload, payload_hash
from ai.provider import OpenAICompatible, ProviderSettings
from collectors.local_devices import connected_context, discover_devices
from collectors.netsh_scanner import scan_netsh
from core.edition_reports import export_report, report_text
from database.edition_repository import compare_assessments
from domain.models import AccessPoint, identifier
from gui.workers import Worker
from importers.metadata import import_evidence, preview_file
from infrastructure.processes import dependency_status
from normalization.evidence import BOOL_FIELDS, FIELDS, LIST_FIELDS, PROTOCOLS, make_evidence, merge, resolve_field, snapshot_for


def text_dialog(parent, title: str, text: str, confirm=False):
    dialog = tk.Toplevel(parent)
    dialog.title(title)
    dialog.geometry("900x620")
    box = tk.Text(dialog, wrap="word")
    box.pack(fill="both", expand=True, padx=12, pady=12)
    scroll = ttk.Scrollbar(box, command=box.yview)
    scroll.pack(side="right", fill="y")
    box.configure(yscrollcommand=scroll.set)
    box.insert("1.0", text)
    box.configure(state="disabled")
    chosen = []
    if confirm:
        def accept():
            chosen.append(True)
            dialog.destroy()
        ttk.Button(dialog, text="Confirm this data", command=accept).pack(side="left", padx=12, pady=10)
        ttk.Button(dialog, text="Cancel", command=dialog.destroy).pack(side="right", padx=12, pady=10)
        dialog.transient(parent.winfo_toplevel())
        dialog.grab_set()
        parent.wait_window(dialog)
        return bool(chosen)
    ttk.Button(dialog, text="Close", command=dialog.destroy).pack(pady=8)
    return dialog


def tree(parent, columns, widths=None, selectmode="browse"):
    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True, padx=10, pady=6)
    widget = ttk.Treeview(frame, columns=columns, show="headings", selectmode=selectmode)
    for index, col in enumerate(columns):
        widget.heading(col, text=col)
        widget.column(col, width=widths[index] if widths else 130, minwidth=60)
    y = ttk.Scrollbar(frame, orient="vertical", command=widget.yview)
    x = ttk.Scrollbar(frame, orient="horizontal", command=widget.xview)
    widget.configure(yscrollcommand=y.set, xscrollcommand=x.set)
    widget.grid(row=0, column=0, sticky="nsew")
    y.grid(row=0, column=1, sticky="ns")
    x.grid(row=1, column=0, sticky="ew")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    return widget


class Page(ttk.Frame):
    def __init__(self, parent, app, title):
        super().__init__(parent)
        self.app = app
        self.worker = Worker(self)
        ttk.Label(self, text=title, font=("Segoe UI", 18, "bold")).pack(anchor="w", padx=14, pady=12)
        self.bar = ttk.Frame(self)
        self.bar.pack(fill="x", padx=10)
        self.status = tk.StringVar(value="Ready")
        ttk.Label(self, textvariable=self.status, wraplength=950).pack(anchor="w", padx=12, pady=6)
        self.progress = ttk.Progressbar(self, mode="indeterminate")
        self.progress.pack(fill="x", padx=12)

    def button(self, text, command):
        button = ttk.Button(self.bar, text=text, command=command)
        button.pack(side="left", padx=3, pady=3)
        return button

    def editable(self):
        if self.app.job_owner:
            messagebox.showinfo("Working", "Wait for the current operation to finish.", parent=self)
            return False
        return True

    def run(self, call, done):
        if not self.editable():
            return
        self.app.job_owner = self
        buttons = [w for w in self.bar.winfo_children() if isinstance(w, ttk.Button)]
        for button in buttons:
            button.state(["disabled"])
        self.status.set("Working...")
        self.progress.start(12)

        def finish():
            self.progress.stop()
            self.app.job_owner = None
            for button in buttons:
                button.state(["!disabled"])

        def success(value):
            finish()
            self.status.set("Completed")
            try:
                done(value)
            except Exception as exc:
                messagebox.showerror("Display error", str(exc), parent=self)

        def failure(exc):
            finish()
            self.status.set(str(exc))
            messagebox.showerror("Operation failed", str(exc), parent=self)

        self.worker.start(call, success, failure)

    def change_snapshot(self, snapshot):
        self.app.snapshot = snapshot
        self.app.result = self.app.ai_analysis = None


class DashboardPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Secure Wave Analyzer - AI Edition")
        self.button("Scan Wi-Fi", lambda: app.show_page("WiFi Networks"))
        self.button("Assessment", lambda: app.show_page("Security Assessment"))
        self.button("History", lambda: app.show_page("History"))
        self.info = tk.Text(self, wrap="word", height=18)
        self.info.pack(fill="both", expand=True, padx=12, pady=12)
        self.refresh()

    def refresh(self):
        scans = self.app.service.repository.scans(limit=1)
        assessments = self.app.service.repository.assessments(limit=20)
        latest = scans[0] if scans else None
        distribution = {k: sum(r["risk"] == k for r in assessments) for k in ("LOW", "MEDIUM", "HIGH")}
        text = (f"Networks in latest scan: {len(latest['access_points']) if latest else 0}\n"
                f"Last scan: {latest['observed_at'] if latest else 'Not scanned'}\n"
                f"Last assessment: {assessments[0]['created_at'] if assessments else 'Not assessed'}\n"
                f"Recent assessment risk distribution (up to 20 records): {distribution}\n"
                f"Unassigned risk: {sum(r['risk'] is None for r in assessments)}\n"
                f"AI configuration: {'Saved; connection not automatically tested' if self.app.service.repository.provider_settings() else 'Not configured'}\n\n"
                "Quick: 9 scan-based rules. Advanced: 18 rules with optional reported/imported configuration.\n"
                "Risk uses grouped requirement failures only. Hardening/observations do not increase risk.\n"
                "No Risk Findings Detected differs from Insufficient Evidence. Neither certifies absolute safety.\n"
                "Local device discovery requires separate permission and an exact connected BSSID match.\n\n"
                "Recent activity:\n" + "\n".join(f"{a['created_at']} {a['mode']} {a['risk'] or 'Unassigned'}" for a in assessments[:8]))
        self.info.config(state="normal")
        self.info.delete("1.0", "end")
        self.info.insert("1.0", text)
        self.info.config(state="disabled")


class WifiNetworksPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Nearby Wi-Fi Networks")
        self.button("Scan Networks", self.scan)
        self.button("Netsh Fallback", self.netsh)
        self.button("View Details", self.details)
        self.button("Assess Selected", self.choose)
        self.interface = tk.StringVar(value="All interfaces")
        self.interfaces = ttk.Combobox(self, textvariable=self.interface, values=["All interfaces"], state="readonly", width=70)
        self.interfaces.pack(anchor="w", padx=12, pady=4)
        self.query = tk.StringVar()
        ttk.Entry(self, textvariable=self.query).pack(fill="x", padx=12, pady=4)
        self.query.trace_add("write", lambda *_: self.refresh())
        self.table = tree(self, ["SSID", "BSSID", "Protocol", "Cipher", "Signal", "Channel", "Band", "Source"], [160, 155, 160, 100, 70, 65, 70, 110])
        self.table.bind("<Double-1>", lambda event: self.details())
        ttk.Button(self, text="Cancel scan (cooperative)", command=self.worker.cancel.set).pack(anchor="w", padx=12, pady=4)
        self.refresh()

    def scan(self):
        chosen = self.interface.get()
        interface_id = None if chosen == "All interfaces" else chosen.split(" | ", 1)[0]
        self.run(lambda: self.app.service.scan(interface_id, self.worker.cancel), self.scanned)

    def netsh(self):
        def collect():
            result = scan_netsh()
            self.app.service.repository.save_scan(asdict(result))
            return result
        self.run(collect, self.scanned)

    def scanned(self, result):
        self.app.scan_result = result
        self.status.set(f"{len(result.access_points)} BSSID records; {result.source_tool}; freshness: {result.freshness}. " + " ".join(result.warnings))
        self.interfaces.configure(values=["All interfaces"] + [i["id"] + " | " + i["description"] for i in result.interfaces])
        self.refresh()

    def refresh(self):
        self.table.delete(*self.table.get_children())
        self.rows = {}
        result = self.app.scan_result
        if result is None:
            return
        query = self.query.get().casefold()
        for index, ap in enumerate(result.access_points):
            if query and query not in (ap.ssid + ap.bssid).casefold():
                continue
            key = str(index)
            self.rows[key] = ap
            m = ap.metadata
            self.table.insert("", "end", iid=key, values=(ap.ssid or "(Hidden SSID)", ap.bssid,
                ap.security.get("protocol", "Unknown"), ap.security.get("cipher_summary", "/".join(ap.security.get("pairwise_ciphers", [])) or "Unknown"),
                str(m.get("rssi_dbm", m.get("signal_percent", "Unknown"))), m.get("channel", "Unknown"), m.get("band", "Unknown"), ap.source_tool))

    def selected(self):
        selection = self.table.selection()
        return self.rows.get(selection[0]) if selection else None

    def details(self):
        ap = self.selected()
        if ap:
            text_dialog(self, "Network details - advertised metadata", json.dumps(asdict(ap), indent=2, ensure_ascii=False))

    def choose(self):
        ap = self.selected()
        if not ap or not self.editable():
            return
        self.app.selected_ap = ap
        self.change_snapshot(snapshot_for(ap))
        self.app.show_page("Security Assessment")


class AssessmentPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Security Configuration Assessment")
        self.button("Run Security Rules", self.assess)
        self.button("Manual Input", self.manual)
        self.button("Import", lambda: app.show_page("Data Import"))
        self.button("View Evidence", self.evidence)
        self.button("Analyze with AI", self.ai)
        self.button("Export", self.export)
        options = ttk.Frame(self)
        options.pack(fill="x", padx=12, pady=6)
        self.mode = tk.StringVar(value="quick")
        mode = ttk.Combobox(options, textvariable=self.mode, values=["quick", "advanced"], state="readonly", width=15)
        mode.pack(side="left")
        mode.bind("<<ComboboxSelected>>", self.mode_changed)
        self.context = tk.StringVar(value="unknown")
        context = ttk.Combobox(options, textvariable=self.context, values=["unknown", "home", "public", "small_office"], state="readonly", width=18)
        context.pack(side="left", padx=8)
        context.bind("<<ComboboxSelected>>", self.context_changed)
        ttk.Button(options, text="Manual target", command=self.manual_target).pack(side="left", padx=8)
        self.target_label = ttk.Label(self, wraplength=950)
        self.target_label.pack(anchor="w", padx=12)
        self.table = tree(self, ["Rule", "Type", "Status", "Severity", "Finding"], [145, 100, 130, 70, 350])
        self.table.bind("<<TreeviewSelect>>", lambda event: self.rule_details())
        self.detail = tk.Text(self, height=8, wrap="word")
        self.detail.pack(fill="x", padx=12, pady=5)
        self.refresh()

    def refresh(self):
        snapshot, result = self.app.snapshot, self.app.result
        self.table.delete(*self.table.get_children())
        if not snapshot:
            self.target_label.config(text="Select a scanned BSSID, or create a manual target for Advanced Assessment.")
            return
        self.mode.set(snapshot["assessment_mode"])
        self.context.set(snapshot["scope"]["usage_context"])
        self.target_label.config(text=f"Target: {snapshot['target']['ssid_display'] or '(hidden/manual)'} / {snapshot['target']['bssid'] or 'manual'} | {len(snapshot['evidence'])} evidence records")
        if result:
            for rule in result["rules"]:
                self.table.insert("", "end", iid=rule["rule_id"], values=(rule["rule_id"], rule["finding_type"], rule["status"], rule["severity"] or "-", rule["title"]))
            self.status.set(f"{result['assessment_status']} | Risk: {result['configuration_risk'] or 'Unassigned'} | {result['completeness']} | {result['counts']}" + (" | Provisional: reported evidence" if result["provisional"] else ""))
            self.set_detail("\n".join(result["limitations"]) + "\nMissing: " + ", ".join(result["missing_fields"]) + "\nConflicts: " + ", ".join(result["conflicting_fields"]))
        else:
            self.status.set("Not assessed. Missing administrative configuration does not block Advanced Assessment.")
            self.set_detail("Security Rules work offline. No Risk Findings Detected does not certify absolute safety.\nAI explanations require a separate redacted payload preview and confirmation.")

    def set_detail(self, value):
        self.detail.config(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", value)
        self.detail.config(state="disabled")

    def rule_details(self):
        selection = self.table.selection()
        if selection and self.app.result:
            rule = next(r for r in self.app.result["rules"] if r["rule_id"] == selection[0])
            self.set_detail(json.dumps(rule, ensure_ascii=False, indent=2))

    def mode_changed(self, event=None):
        s = self.app.snapshot
        if not s or not self.editable():
            self.refresh()
            return
        mode = self.mode.get()
        if mode == "quick" and any(e["source_type"] != "automatically_observed" for e in s["evidence"]):
            if not messagebox.askyesno("Quick scope", "Quick excludes manual/imported evidence from this working snapshot. Saved history stays intact. Continue?", parent=self):
                self.refresh()
                return
        s = copy.deepcopy(s)
        s["assessment_mode"] = mode
        s["scope"]["administration"] = mode == "advanced"
        if mode == "quick":
            s["evidence"] = [e for e in s["evidence"] if e["source_type"] == "automatically_observed" and e["information_basis"] == "observed"]
            s["field_resolutions"] = []
        s["snapshot_id"] = identifier("snapshot")
        self.change_snapshot(s)
        self.refresh()

    def context_changed(self, event=None):
        if self.app.snapshot and self.editable():
            s = copy.deepcopy(self.app.snapshot)
            s["scope"]["usage_context"] = self.context.get()
            s["snapshot_id"] = identifier("snapshot")
            self.change_snapshot(s)
        self.refresh()

    def manual_target(self):
        if not self.editable():
            return
        name = simpledialog.askstring("Manual target", "Network label (no credentials):", parent=self)
        if name is None:
            return
        s = snapshot_for(mode="advanced")
        s["target"]["ssid_display"] = name[:256]
        bssid = simpledialog.askstring("Manual target", "BSSID if known; leave empty if unavailable:", parent=self)
        if bssid:
            from normalization.evidence import MAC
            if not MAC.fullmatch(bssid.upper()):
                messagebox.showerror("Invalid BSSID", "Use AA:BB:CC:DD:EE:FF", parent=self)
                return
            s["target"]["bssid"] = bssid.upper()
        self.app.selected_ap = None
        self.change_snapshot(s)
        self.refresh()

    def assess(self):
        if not self.app.snapshot:
            messagebox.showinfo("Select target", "Select a Wi-Fi BSSID or create a manual target first.", parent=self)
            return
        snapshot = copy.deepcopy(self.app.snapshot)
        def done(result):
            self.app.result, self.app.ai_analysis = result, None
            self.refresh()
        self.run(lambda: self.app.service.assess(snapshot), done)

    def manual(self):
        if self.app.snapshot and self.editable():
            if self.app.snapshot["assessment_mode"] != "advanced":
                self.mode.set("advanced")
                self.mode_changed()
            ManualDialog(self)

    def evidence(self):
        if self.app.snapshot:
            EvidenceDialog(self)

    def ai(self):
        if not self.app.result or not self.editable():
            return
        snapshot, result = copy.deepcopy(self.app.snapshot), copy.deepcopy(self.app.result)
        payload = build_payload(snapshot, result)
        config = self.app.service.repository.provider_settings() or {}
        destination = f"Provider: {config.get('name', 'Not configured')}\nBase URL: {config.get('base_url', 'Not configured')}\nModel: {config.get('model', 'Not configured')}\nThis request may incur provider charges.\n\n"
        if not text_dialog(self, "Confirm AI request - sends metadata to configured provider", destination + json.dumps(payload, ensure_ascii=False, indent=2), confirm=True):
            return
        def done(analysis):
            self.app.ai_analysis = analysis
            text_dialog(self, "AI-generated explanation - advisory, review against evidence", json.dumps(analysis, ensure_ascii=False, indent=2))
            self.status.set("AI explanation saved. Deterministic findings remain unchanged.")
        self.run(lambda: self.app.service.analyze_ai(snapshot, result, payload_hash(payload)), done)

    def export(self):
        if not self.app.result:
            return
        bundle = self.app.service.repository.assessment(self.app.result["assessment_id"])
        path = filedialog.asksaveasfilename(parent=self, defaultextension=".pdf", filetypes=[("PDF", "*.pdf"), ("CSV", "*.csv"), ("JSON", "*.json")])
        if path:
            self.run(lambda: export_report(bundle, path), lambda _: self.status.set("Report exported."))


class ManualDialog(tk.Toplevel):
    def __init__(self, page):
        super().__init__(page)
        self.title("Advanced configuration - do not enter actual passwords")
        self.geometry("760x650")
        self.page = page
        ttk.Label(self, text="Reported configuration is unverified by default. Unknown fields may remain blank.", wraplength=700).pack(padx=10, pady=10)
        outer = ttk.Frame(self)
        outer.pack(fill="both", expand=True)
        canvas = tk.Canvas(outer)
        scroll = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        form = ttk.Frame(canvas)
        canvas.create_window((0, 0), window=form, anchor="nw")
        form.bind("<Configure>", lambda event: canvas.configure(scrollregion=canvas.bbox("all")))
        self.values = {}
        hidden = {"security_ie_invalid", "wpa1_offered", "legacy_cipher_offered", "cipher_suites_complete"}
        for index, name in enumerate(sorted(FIELDS - hidden)):
            ttk.Label(form, text=name.replace("_", " ")).grid(row=index, column=0, sticky="w", padx=10, pady=3)
            variable = tk.StringVar(value="Unknown")
            self.values[name] = variable
            choices = ["Unknown", "Not Applicable"]
            if name in BOOL_FIELDS:
                choices += ["true", "false"]
            elif name == "protocol":
                choices += sorted(PROTOCOLS)
            elif name == "admin_transport":
                choices += ["HTTP", "HTTPS", "OTHER"]
            elif name == "eap_method":
                choices += ["EAP-TLS", "PEAP", "EAP-TTLS", "OTHER"]
            elif name == "password_type":
                choices += ["passphrase", "raw_psk"]
            ttk.Combobox(form, textvariable=variable, values=choices, state="readonly" if name in BOOL_FIELDS or name in {"protocol", "admin_transport", "eap_method", "password_type"} else "normal", width=32).grid(row=index, column=1, padx=8, pady=3)
        self.verified = tk.BooleanVar(value=False)
        ttk.Checkbutton(self, text="I verified these supplied fields against a reliable configuration source", variable=self.verified).pack(anchor="w", padx=10)
        self.notes = tk.StringVar()
        ttk.Label(self, text="Source/verification note (no credentials):").pack(anchor="w", padx=10)
        ttk.Entry(self, textvariable=self.notes).pack(fill="x", padx=10, pady=5)
        ttk.Label(self, text="Suite lists use semicolons. Minimum length describes policy, not your actual password. Project minimum: 12.").pack(padx=10, pady=5)
        ttk.Button(self, text="Preview and add evidence", command=self.save).pack(pady=8)

    def save(self):
        if not self.page.editable():
            return
        try:
            snapshot = self.page.app.snapshot
            additions = []
            for field, variable in self.values.items():
                value = variable.get().strip()
                if value in {"", "Unknown"}:
                    continue
                na = value == "Not Applicable"
                additions.append(make_evidence(snapshot["target"]["target_id"], field, None if na else value,
                    source="manually_provided", tool="Router configuration form", basis="reported",
                    verification="verified" if self.verified.get() else "unverified", notes=self.notes.get(),
                    availability="not_applicable" if na else None))
            if not additions:
                self.destroy()
                return
            if text_dialog(self, "Confirm reported evidence", json.dumps(additions, indent=2, ensure_ascii=False), confirm=True):
                self.page.change_snapshot(merge(snapshot, additions))
                self.page.refresh()
                self.destroy()
        except Exception as exc:
            messagebox.showerror("Invalid configuration", str(exc), parent=self)


class EvidenceDialog(tk.Toplevel):
    def __init__(self, page):
        super().__init__(page)
        self.page = page
        self.title("Evidence - all sources retained")
        self.geometry("1050x600")
        self.table = tree(self, ["Field", "Value", "Basis", "Verified", "Time", "Tool"], selectmode="extended")
        for e in page.app.snapshot["evidence"]:
            self.table.insert("", "end", iid=e["evidence_id"], values=(e["field_name"], str(e["normalized_value"]), e["information_basis"], e["verification_status"], e["observed_at"], e["source_tool"]))
        ttk.Button(self, text="View selected evidence", command=self.details).pack(side="left", padx=10, pady=10)
        ttk.Button(self, text="Resolve field using selected evidence", command=self.resolve).pack(side="left", padx=10, pady=10)

    def details(self):
        selected = set(self.table.selection())
        text_dialog(self, "Evidence details", json.dumps([e for e in self.page.app.snapshot["evidence"] if e["evidence_id"] in selected], indent=2, ensure_ascii=False))

    def resolve(self):
        if not self.page.editable():
            return
        selected = list(self.table.selection())
        fields = {e["field_name"] for e in self.page.app.snapshot["evidence"] if e["evidence_id"] in selected}
        if len(fields) != 1:
            messagebox.showinfo("Select one field", "Select one or more agreeing evidence rows for a single field.", parent=self)
            return
        reason = simpledialog.askstring("Resolution reason", "Why should this evidence be used? Original sources will be retained.", parent=self)
        if reason:
            try:
                self.page.change_snapshot(resolve_field(self.page.app.snapshot, fields.pop(), selected, reason))
                self.page.refresh()
                self.destroy()
            except Exception as exc:
                messagebox.showerror("Cannot resolve", str(exc), parent=self)


class ImportPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Import Security Metadata")
        self.button("Select CSV / JSON / PCAP", self.select_file)
        self.button("Confirm Import", self.confirm)
        self.button("Assessment", lambda: app.show_page("Security Assessment"))
        self.rows = []
        self.table = tree(self, ["BSSID", "Field", "Value", "Observation time", "Basis"])

    def select_file(self):
        path = filedialog.askopenfilename(parent=self, filetypes=[("Metadata/capture", "*.csv *.json *.pcap *.pcapng")])
        if not path:
            return
        mapping = None
        if path.lower().endswith(".csv"):
            custom = messagebox.askyesno("CSV columns", "Map nonstandard column names? Choose No for the documented five-column format.", parent=self)
            if custom:
                mapping = {}
                for name in ("bssid", "field_name", "value", "observed_at", "information_basis"):
                    column = simpledialog.askstring("CSV mapping", "Source column for " + name + ":", parent=self)
                    if not column:
                        return
                    mapping[name] = column
        def done(rows):
            self.rows = rows
            self.table.delete(*self.table.get_children())
            for index, row in enumerate(rows):
                self.table.insert("", "end", iid=str(index), values=(row["bssid"], row["field_name"], str(row["value"]), row["observed_at"], row["information_basis"]))
            self.status.set(f"Validated {len(rows)} rows. Confirm target/time before importing; only selected target BSSID will be used.")
        self.run(lambda: preview_file(path, mapping), done)

    def confirm(self):
        if not self.app.snapshot or not self.rows or not self.editable():
            messagebox.showinfo("Select target", "Select/create a target BSSID in Assessment, then preview an import.", parent=self)
            return
        snapshot = copy.deepcopy(self.app.snapshot)
        snapshot["assessment_mode"] = "advanced"
        snapshot["scope"]["administration"] = True
        selected = [row for row in self.rows if row["bssid"] == snapshot["target"]["bssid"]]
        if not selected:
            messagebox.showerror("Target mismatch", "No imported metadata matches the selected BSSID.", parent=self)
            return
        text = f"Target BSSID: {snapshot['target']['bssid']}\nUsing {len(selected)} rows; excluding {len(self.rows)-len(selected)} rows for other BSSIDs.\n\n" + json.dumps(selected, indent=2, ensure_ascii=False)
        if text_dialog(self, "Confirm target and observation times - Advanced Assessment", text, confirm=True):
            try:
                self.change_snapshot(merge(snapshot, import_evidence(selected, snapshot, confirmed=True)))
                self.app.show_page("Security Assessment")
            except Exception as exc:
                messagebox.showerror("Import rejected", str(exc), parent=self)


class HistoryPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Scan and Assessment History")
        self.button("Refresh", self.refresh)
        self.button("View Assessment", self.view)
        self.button("Compare Two", self.compare)
        self.button("Delete Assessment", self.delete)
        self.query = tk.StringVar()
        ttk.Entry(self, textvariable=self.query).pack(fill="x", padx=12, pady=4)
        self.query.trace_add("write", lambda *_: self.refresh())
        self.table = tree(self, ["Time", "SSID", "BSSID", "Mode", "Risk"], selectmode="extended")
        self.scans = tree(self, ["Scan time", "BSSIDs", "Source", "Freshness"], selectmode="extended")
        ttk.Button(self, text="Compare two scans", command=self.compare_scans).pack(pady=3)
        self.refresh()

    def refresh(self):
        self.table.delete(*self.table.get_children())
        for row in self.app.service.repository.assessments(self.query.get()):
            self.table.insert("", "end", iid=row["assessment_id"], values=(row["created_at"], row["ssid"] or "(hidden/manual)", row["bssid"] or "manual", row["mode"], row["risk"] or "Unassigned"))
        self.scans.delete(*self.scans.get_children())
        self.scan_rows = {}
        for scan in self.app.service.repository.scans():
            self.scan_rows[scan["scan_id"]] = scan
            self.scans.insert("", "end", iid=scan["scan_id"], values=(scan["observed_at"], len(scan["access_points"]), scan["source_tool"], scan["freshness"]))

    def view(self):
        selection = self.table.selection()
        if len(selection) == 1 and self.editable():
            bundle = self.app.service.repository.assessment(selection[0])
            self.app.snapshot, self.app.result = bundle["snapshot"], bundle["result"]
            self.app.show_page("Security Assessment")

    def compare(self):
        selection = self.table.selection()
        if len(selection) == 2:
            try:
                bundles = sorted((self.app.service.repository.assessment(i) for i in selection), key=lambda b: b["result"]["assessed_at"])
                text_dialog(self, "Assessment comparison", json.dumps(compare_assessments(*bundles), indent=2))
            except ValueError as exc:
                messagebox.showerror("Comparison", str(exc), parent=self)

    def delete(self):
        selected = self.table.selection()
        if selected and self.editable() and messagebox.askyesno("Delete history", f"Delete {len(selected)} selected assessment(s) and their AI explanations?", parent=self):
            for ident in selected:
                self.app.service.repository.delete_assessment(ident)
                if self.app.result and self.app.result["assessment_id"] == ident:
                    self.app.result = None
            self.refresh()

    def compare_scans(self):
        selected = self.scans.selection()
        if len(selected) != 2:
            return
        before, after = sorted((self.scan_rows[i] for i in selected), key=lambda r: r["observed_at"])
        a = {ap["bssid"]: ap for ap in before["access_points"]}
        b = {ap["bssid"]: ap for ap in after["access_points"]}
        text_dialog(self, "Scan comparison - observation changes, not attack detection", json.dumps({
            "before": before["observed_at"], "after": after["observed_at"], "added": sorted(b.keys()-a.keys()), "not_observed_again": sorted(a.keys()-b.keys()),
            "security_changed": [key for key in a.keys() & b.keys() if a[key]["security"] != b[key]["security"]],
            "limitation": "Missing BSSID in a scan may reflect visibility/cache; does not establish a security event."}, indent=2))


class ReportsPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Assessment Reports")
        self.button("Preview Selected Assessment", self.preview)
        self.button("Export PDF / CSV / JSON", self.export)
        ttk.Label(self, text="Choose an assessment from History first, or run Security Rules. Export preserves the saved snapshot and separates AI explanation.", wraplength=900).pack(padx=12, pady=20)

    def bundle(self):
        if not self.app.result:
            messagebox.showinfo("Assessment needed", "Run an assessment or view one from History first.", parent=self)
            return None
        return self.app.service.repository.assessment(self.app.result["assessment_id"])

    def preview(self):
        bundle = self.bundle()
        if bundle:
            text_dialog(self, "Report preview", report_text(bundle))

    def export(self):
        bundle = self.bundle()
        if bundle:
            path = filedialog.asksaveasfilename(parent=self, defaultextension=".pdf", filetypes=[("PDF", "*.pdf"), ("CSV", "*.csv"), ("JSON", "*.json")])
            if path:
                self.run(lambda: export_report(bundle, path), lambda _: self.status.set("Report exported successfully."))


class SettingsPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "AI and Application Settings")
        self.button("Save Settings", self.save)
        self.button("Test Configured Model", self.test)
        self.button("Reset Settings / Key", self.reset)
        self.button("Application Diagnostics", self.diagnostics)
        form = ttk.Frame(self)
        form.pack(fill="x", padx=12, pady=8)
        existing = app.service.repository.provider_settings() or asdict(ProviderSettings())
        self.values = {}
        choices = {"provider_type": ["openai-compatible"], "token_parameter": ["omit", "max_tokens", "max_completion_tokens"],
                   "response_format": ["prompt-only", "json_object", "json_schema"], "send_temperature": ["False", "True"], "retries": ["0", "1"]}
        for index, (name, value) in enumerate(existing.items()):
            ttk.Label(form, text=name.replace("_", " ").title()).grid(row=index, column=0, sticky="w", padx=8, pady=2)
            variable = tk.StringVar(value=str(value))
            self.values[name] = variable
            if name in choices:
                entry = ttk.Combobox(form, textvariable=variable, values=choices[name], state="readonly", width=48)
            else:
                entry = ttk.Entry(form, textvariable=variable, width=52)
            entry.grid(row=index, column=1, sticky="ew", padx=8, pady=2)
        form.columnconfigure(1, weight=1)
        ttk.Label(form, text="API Key (leave empty to retain current key)").grid(row=len(existing), column=0, sticky="w", padx=8)
        self.key = tk.StringVar()
        ttk.Entry(form, textvariable=self.key, show="*", width=52).grid(row=len(existing), column=1, sticky="ew", padx=8)
        self.persist = tk.BooleanVar(value=False)
        ttk.Checkbutton(self, text="Store key in Windows Credential Manager (otherwise session only)", variable=self.persist).pack(anchor="w", padx=18, pady=4)
        ttk.Label(self, text="Only enable parameters supported by your provider/model. Test calls the configured model and may incur charges. No automatic AI requests.", wraplength=920).pack(anchor="w", padx=18, pady=6)

    def config(self):
        values = {k: v.get().strip() for k, v in self.values.items()}
        for key in ("timeout", "max_output_tokens", "retries"):
            values[key] = int(values[key])
        values["temperature"] = float(values["temperature"])
        values["send_temperature"] = values["send_temperature"] == "True"
        config = ProviderSettings(**values)
        config.validate()
        return config

    def save(self):
        if not self.editable():
            return
        try:
            config = self.config()
            old = self.app.service.repository.provider_settings()
            if old and old["base_url"] != config.base_url:
                delete_key("configured-provider")
            self.app.service.repository.save_settings(asdict(config))
            storage = "Existing key retained"
            if self.key.get():
                storage = store_key("configured-provider", self.key.get(), self.persist.get())
                self.key.set("")
            self.status.set("Settings saved. Key storage: " + storage)
        except Exception as exc:
            messagebox.showerror("Settings error", str(exc), parent=self)

    def test(self):
        if not self.editable():
            return
        try:
            config = self.config()
            saved = self.app.service.repository.provider_settings()
            changed_endpoint = saved and saved["base_url"] != config.base_url
            key = self.key.get() or (None if changed_endpoint else read_key("configured-provider"))
            if not key:
                raise ValueError("Enter an API key for this endpoint first; saved keys are not reused across changed endpoints")
            if messagebox.askyesno("Test model connection", f"Send a minimal test request to {config.base_url}, model {config.model}? This may incur charges.", parent=self):
                self.run(lambda: OpenAICompatible(config, key).test_connection(), lambda result: self.status.set(str(result)))
        except Exception as exc:
            messagebox.showerror("Connection settings", str(exc), parent=self)

    def reset(self):
        if self.editable() and messagebox.askyesno("Reset", "Remove saved provider settings and its stored/session API key?", parent=self):
            delete_key("configured-provider")
            self.app.service.repository.reset_provider_settings()
            for k, v in asdict(ProviderSettings()).items():
                self.values[k].set(str(v))
            self.key.set("")
            self.status.set("Provider settings and key removed.")

    def diagnostics(self):
        from config.settings import settings
        status = {**dependency_status(), "Database location": str(self.app.service.repository.path),
                  "Application version": settings.app_version,
                  "Native status meaning": "Windows API available; actual scan/permissions checked when scanning",
                  "Optional tools": "Not installed automatically. Missing tools disable only their own function."}
        if self.app.scan_result:
            status["Last scan interfaces"] = self.app.scan_result.interfaces
        text_dialog(self, "Application diagnostics", json.dumps(status, indent=2))


class DevicesPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Authorized Local Device Inventory")
        self.button("Read Connected Scope", self.read_scope)
        self.button("Scan Devices", self.scan)
        self.button("Mark Known", lambda: self.mark("known"))
        self.button("Mark Unrecognized", lambda: self.mark("unrecognized"))
        self.button("Compare Inventories", self.compare)
        self.method = tk.StringVar(value="scapy")
        ttk.Combobox(self, textvariable=self.method, values=["scapy", "nmap"], state="readonly").pack(anchor="w", padx=12, pady=4)
        self.services = tk.BooleanVar(value=False)
        ttk.Checkbutton(self, text="Nmap basic service discovery (20 ports; requires separate permission confirmation)", variable=self.services).pack(anchor="w", padx=12)
        self.scope = None
        self.rows = []
        self.table = tree(self, ["IP", "MAC", "Hostname", "Vendor", "Status", "Method", "Last Seen", "Services"])
        ttk.Label(self, text="Unrecognized means not labelled by you. It is not an attack verdict. Open services alone are not vulnerabilities. No device evidence is attached to a different BSSID.", wraplength=920).pack(padx=12, pady=8)

    def read_scope(self):
        def done(scope):
            self.scope = scope
            self.status.set(json.dumps(scope))
        self.run(connected_context, done)

    def scan(self):
        if not self.scope or not self.app.snapshot:
            messagebox.showinfo("Scope needed", "Select a target Wi-Fi BSSID and read the currently connected scope first.", parent=self)
            return
        scope = copy.deepcopy(self.scope)
        target = self.app.snapshot["target"]["bssid"]
        if target != scope["bssid"]:
            messagebox.showerror("BSSID mismatch", "Selected Wi-Fi is not the currently connected BSSID.", parent=self)
            return
        message = f"Confirm you are authorized to discover devices on {scope['subnet']} via {scope['interface']} for BSSID {target}.\nMethod: {self.method.get()}; basic services: {self.services.get()}. No external networks will be scanned."
        if not messagebox.askyesno("Authorized scope required", message, parent=self):
            return
        method, services = self.method.get(), self.services.get()
        def collect():
            rows = discover_devices(target_bssid=target, connected_bssid=scope["bssid"], subnet=scope["subnet"],
                local_address=scope["local_address"], interface=scope["interface"], authorized=True, method=method, services=services)
            previous = self.app.service.repository.inventories(target)
            known = {d.get("mac") for d in previous[0]["devices"] if d.get("status") == "known"} if previous else set()
            for row in rows:
                if row.get("mac") in known:
                    row["status"] = "known"
                if previous:
                    old = next((d for d in previous[0]["devices"] if d.get("mac") == row.get("mac") and row.get("mac")), None)
                    if old:
                        row["first_seen"] = old.get("first_seen", row["first_seen"])
            self.app.service.repository.save_inventory(target, rows)
            return rows
        def done(rows):
            self.rows = rows
            self.inventory_bssid = target
            self.render()
            self.status.set(f"{len(rows)} hosts observed on the confirmed connected scope. Partial visibility is possible.")
        self.run(collect, done)

    def render(self):
        self.table.delete(*self.table.get_children())
        for index, row in enumerate(self.rows):
            self.table.insert("", "end", iid=str(index), values=(row.get("ip"), row.get("mac"), row.get("hostname", "Unknown"), row.get("vendor", "Unknown"), row["status"], row["method"], row.get("last_seen", ""), str(row.get("ports", []))))

    def mark(self, status):
        selected = self.table.selection()
        if selected and self.editable():
            self.rows[int(selected[0])]["status"] = status
            self.app.service.repository.save_inventory(self.inventory_bssid, self.rows)
            self.render()

    def compare(self):
        if not self.app.snapshot or not self.app.snapshot["target"]["bssid"]:
            return
        history = self.app.service.repository.inventories(self.app.snapshot["target"]["bssid"])
        if len(history) < 2:
            messagebox.showinfo("Inventory history", "At least two inventories for this BSSID are needed.", parent=self)
            return
        before, after = history[1], history[0]
        key = lambda d: d.get("mac") or d.get("ip")
        a, b = {key(d) for d in before["devices"]}, {key(d) for d in after["devices"]}
        text_dialog(self, "Inventory differences - not attack detection", json.dumps({"before": before["created_at"], "after": after["created_at"], "added": sorted(b-a), "not_observed_again": sorted(a-b)}, indent=2))
