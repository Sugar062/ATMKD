"""Assessment/history/report actions operate on explicit selected saved records."""
from __future__ import annotations
import json
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from application.wifi_evidence.library import export_assessment
from gui.folders import open_folder
from secure_wave.application.presentation import comparison, local_time, field_label, value_text
from core.edition_reports import export_report
from secure_wave.domain.models import AccessPoint
from gui.pages.assessment import overview_parts
from gui.pages.scanner import network_details
from gui.components import Page, tree, DocumentView, detail_dialog, text_dialog


class ComparisonDialog(tk.Toplevel):
    def __init__(self,parent,before,after):
        data=comparison(before,after)
        super().__init__(parent);self.title("Compare Assessments");self.geometry("1040x650");self.minsize(720,440)
        ttk.Label(self,text=f"Previous: {local_time(before['result']['assessed_at'])} — {data['previous']}\nCurrent: {local_time(after['result']['assessed_at'])} — {data['current']}",wraplength=980,style="Section.TLabel").pack(anchor="w",padx=14,pady=12)
        ttk.Label(self,text=data["limitation"],wraplength=980,style="Hint.TLabel").pack(anchor="w",padx=14,pady=5)
        category=tk.StringVar(value="All Changes")
        choices=["All Changes","Newly Detected Risks","Resolved Risks","Configuration Changes","Scope Change","Additional Information","Missing Information","Unchanged Findings"]
        combo=ttk.Combobox(self,textvariable=category,values=choices,state="readonly",width=34);combo.pack(anchor="w",padx=14,pady=6)
        table=tree(self,["Security Check","Previous","Current","Change"],[300,150,150,260])
        def render(event=None):
            table.delete(*table.get_children())
            for i,row in enumerate(data["rows"]):
                if category.get()!="All Changes" and not row["change"].startswith(category.get()):continue
                table.insert("","end",iid=str(i),values=(row["check"],row["previous"],row["current"],row["change"]))
        combo.bind("<<ComboboxSelected>>",render);render()
        ttk.Button(self,text="View Technical Comparison",command=lambda:text_dialog(self,"Technical Comparison",json.dumps(data,indent=2))).pack(side="left",padx=14,pady=10)
        ttk.Button(self,text="Close",command=self.destroy).pack(side="right",padx=14,pady=10)


class HistoryPage(Page):
    def __init__(self,parent,app):
        super().__init__(parent,app,"Assessment History")
        self.button("Refresh", self.refresh)
        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=12, pady=8)
        captures, assessments, scans = (ttk.Frame(tabs) for _ in range(3))
        tabs.add(captures, text="Saved Assessments")
        tabs.add(assessments, text="Legacy Reports")
        tabs.add(scans, text="Scan History")
        self.setup_capture_history(captures)
        legacy_actions = ttk.Frame(assessments)
        legacy_actions.pack(fill="x", padx=12)
        for label, action in [("View Report", self.view), ("Compare Selected", self.compare),
                              ("Preview Report", self.preview), ("Export Report", self.export),
                              ("Delete Legacy Reports", self.delete)]:
            ttk.Button(legacy_actions, text=label, command=action).pack(side="left", padx=3)
        options=ttk.Frame(assessments);options.pack(fill="x",padx=12,pady=8)
        ttk.Label(options,text="Search network / BSSID:").pack(side="left")
        self.query=tk.StringVar();ttk.Entry(options,textvariable=self.query,width=30).pack(side="left",padx=6)
        ttk.Label(options,text="Overall result:").pack(side="left",padx=(12,4))
        self.filter=tk.StringVar(value="All")
        box=ttk.Combobox(options,textvariable=self.filter,values=["All","High Risk","Medium Risk","Low Risk","No Risk Findings Detected","Insufficient Evidence"],state="readonly",width=30)
        box.pack(side="left");box.bind("<<ComboboxSelected>>",lambda e:self.refresh())
        self.query.trace_add("write",lambda *_:self.refresh())
        self.table=tree(assessments,["Date and Time","Network Name","BSSID","Mode","Overall Result","Completeness","AI Analysis"],[170,170,155,90,250,130,150],selectmode="extended")
        self.table.bind("<Double-1>",lambda e:self.view())
        self.scans=tree(scans,["Scan Time","Number of BSSIDs","Scanner Source","Freshness"],[200,140,170,260],selectmode="extended")
        bar=ttk.Frame(scans);bar.pack(fill="x",padx=12,pady=7)
        ttk.Button(bar,text="Scan Details",command=self.scan_details).pack(side="left",padx=4)
        ttk.Button(bar,text="Compare Scans",command=self.compare_scans).pack(side="left",padx=4)
        ttk.Label(scans,text="Visibility/cache/source differences are not proof of a security incident.",style="Hint.TLabel").pack(anchor="w",padx=12,pady=6)
        self.refresh()
    def setup_capture_history(self, parent):
        controls = ttk.Frame(parent)
        controls.pack(fill="x", padx=12, pady=8)
        ttk.Label(controls, text="Search Wi-Fi name or ID").pack(side="left")
        self.capture_query = tk.StringVar()
        ttk.Entry(controls, textvariable=self.capture_query, width=24).pack(side="left", padx=6)
        self.capture_filter = tk.StringVar(value="All evidence statuses")
        filter_box = ttk.Combobox(controls, textvariable=self.capture_filter, state="readonly", width=24,
                                  values=["All evidence statuses", "EVIDENCE_READY", "PARTIAL_EVIDENCE", "NO_EVIDENCE", "Unknown"])
        filter_box.pack(side="left", padx=6)
        filter_box.bind("<<ComboboxSelected>>", lambda event: self.render_captures())
        self.capture_query.trace_add("write", lambda *_: self.render_captures())
        actions = ttk.Frame(parent)
        actions.pack(fill="x", padx=12)
        for label, action in [("View Assessment", self.view_capture), ("Open Folder", self.open_capture),
                              ("Export Assessment", self.export_capture), ("Analyze with AI", self.analyze_capture)]:
            ttk.Button(actions, text=label, command=action).pack(side="left", padx=3)
        columns = ("Wi-Fi Name", "Assessment Date", "Assessment Mode", "Security Protocol", "Capture Source",
                   "Frame Count", "Evidence Status", "AI Status", "Risk Level")
        self.capture_table = tree(parent, columns, [180, 155, 100, 115, 120, 85, 150, 185, 95])
        self.capture_table.bind("<Double-1>", lambda event: self.view_capture())
        self.records = []
        self.capture_rows = {}
        self.capture_sort = (1, True)
        for index, col in enumerate(columns):
            self.capture_table.heading(col, command=lambda i=index: self.sort_captures(i))

    def sort_captures(self, column):
        self.capture_sort = (column, not self.capture_sort[1] if self.capture_sort[0] == column else False)
        self.render_captures()

    def render_captures(self):
        table = self.capture_table
        selected = table.selection()
        table.delete(*table.get_children())
        self.capture_rows = {}
        query, quality = self.capture_query.get().strip().casefold(), self.capture_filter.get()

        def fields(row):
            return (row.name.casefold(), row.sort_date, row.mode.casefold(), row.protocol.casefold(), row.source.casefold(),
                    row.frames, row.quality, row.ai_status.casefold(), row.risk)

        column, descending = self.capture_sort
        for row in sorted(self.records, key=lambda row: fields(row)[column], reverse=descending):
            if query not in f"{row.name} {row.identity}".casefold():
                continue
            if quality != "All evidence statuses" and quality != row.quality:
                continue
            key = str(row.folder)
            self.capture_rows[key] = row
            table.insert("", "end", iid=key, values=(row.name, local_time(row.date), row.mode, row.protocol,
                         row.source.replace("_", " ").title(), row.frames, row.quality,
                         row.ai_status, row.risk.replace("_", " ").title() or "—"))
        if selected and selected[0] in self.capture_rows:
            table.selection_set(selected[0])

    def selected_capture(self):
        selection = self.capture_table.selection()
        if not selection:
            messagebox.showinfo("Select an assessment", "Select an assessment in Saved Assessments.", parent=self)
            return None
        return self.capture_rows[selection[0]]

    def view_capture(self):
        row = self.selected_capture()
        if row:
            self.app.latest_assessment = {"folder": row.folder}
            self.app.show_page("Assessment Results")

    def open_capture(self):
        row = self.selected_capture()
        if row:
            try:
                open_folder(row.folder)
            except OSError as exc:
                messagebox.showerror("Assessment folder", str(exc), parent=self)

    def export_capture(self):
        row = self.selected_capture()
        if row and self.editable():
            folder = filedialog.askdirectory(parent=self, title="Export anonymized JSON only")
            if folder:
                self.run(lambda: export_assessment(row.folder, folder),
                         lambda path: messagebox.showinfo("Anonymized bundle", str(path), parent=self),
                         stage="Exporting saved assessment")

    def analyze_capture(self):
        row = self.selected_capture()
        if not row or not self.editable():
            return
        if row.ai_status == "AI analysis completed":
            self.view_capture()
            return
        from ai_core.analyzer import is_configured
        if not is_configured():
            messagebox.showinfo("AI Analysis", "AI Model Not Configured", parent=self)
            return
        if not messagebox.askyesno("Analyze saved evidence",
                                    "Send the saved AI Input to the configured analyzer? "
                                    "An API provider may charge for this request.", parent=self):
            return

        def complete(result):
            self.app.latest_assessment = result
            self.refresh()
            self.app.show_page("Assessment Results")

        self.run(lambda: self.app.assessment_library.replay(row.folder), complete, stage="AI Analysis")

    def refresh(self):
        if not hasattr(self,"table"):return
        try:
            self.records, warnings = self.app.assessment_library.records()
        except (OSError, ValueError) as exc:
            self.records, warnings = [], [str(exc)]
        self.render_captures()
        self.table.delete(*self.table.get_children())
        for row in self.app.service.repository.assessments(self.query.get()):
            if self.filter.get()!="All" and not row["overall_result"].startswith(self.filter.get()):continue
            self.table.insert("","end",iid=row["assessment_id"],values=(local_time(row["created_at"]),row["ssid"] or "Hidden / manual",row["bssid"] or "Not supplied",row["mode"].title(),row["overall_result"],row["completeness"],row["ai_status"]))
        self.scans.delete(*self.scans.get_children());self.scan_rows={}
        for scan in self.app.service.repository.scans():
            self.scan_rows[scan["scan_id"]]=scan
            self.scans.insert("","end",iid=scan["scan_id"],values=(local_time(scan["observed_at"]),len(scan["access_points"]),scan["source_tool"],scan["freshness"]))
        self.status.set(f"{len(self.records)} saved assessments"
                        + (f" · {len(warnings)} storage or record errors. {warnings[0]}" if warnings else ""))
    def selected_bundle(self):
        ids=self.table.selection()
        if len(ids)!=1:messagebox.showinfo("Select one assessment","Choose exactly one assessment in the Assessment History tab.",parent=self);return None
        return self.app.service.repository.assessment(ids[0])
    def view(self):
        if not self.editable():return
        bundle=self.selected_bundle()
        if bundle:
            self.preview_bundle(bundle)
    def compare(self):
        ids=self.table.selection()
        if len(ids)!=2:messagebox.showinfo("Compare","Select two assessments for the same target BSSID.",parent=self);return
        try:
            bundles=sorted((self.app.service.repository.assessment(i) for i in ids),key=lambda b:b["result"]["assessed_at"])
            ComparisonDialog(self,*bundles)
        except ValueError as exc:messagebox.showerror("Comparison",str(exc),parent=self)
    def preview(self):
        bundle=self.selected_bundle()
        if bundle:
            self.preview_bundle(bundle)

    def preview_bundle(self, bundle):
        dialog = tk.Toplevel(self)
        dialog.title("Legacy Security Report")
        dialog.geometry("940x680")
        view = DocumentView(dialog)
        view.pack(fill="both", expand=True, padx=12, pady=12)
        view.set(overview_parts(bundle))
        ttk.Button(dialog, text="Export This Assessment", command=lambda: self.export_bundle(bundle)).pack(pady=10)

    def export_bundle(self,bundle):
        path=filedialog.asksaveasfilename(parent=self,title="Export selected assessment",initialfile="wifi-security-report.pdf",defaultextension=".pdf",filetypes=[("PDF Report","*.pdf"),("Technical CSV","*.csv"),("Technical JSON","*.json")])
        if path:self.run(lambda:export_report(bundle,path),lambda _:self.exported(path),stage="Exporting selected assessment")
    def exported(self,path):
        self.status.set("Report exported successfully.");messagebox.showinfo("Export complete","The selected assessment was exported to:\n"+path,parent=self)
    def export(self):
        bundle=self.selected_bundle()
        if bundle:self.export_bundle(bundle)
    def delete(self):
        ids=self.table.selection()
        if ids and self.editable() and messagebox.askyesno("Delete selected","Delete the selected assessments and their AI explanations? Scan history is retained.",parent=self):
            for ident in ids:
                self.app.service.repository.delete_assessment(ident)
                if self.app.result and self.app.result["assessment_id"]==ident:self.app.result=None
            self.refresh()
    def scan_details(self):
        ids=self.scans.selection()
        if len(ids)!=1:return
        scan=self.scan_rows[ids[0]];dialog=tk.Toplevel(self);dialog.title("Saved Scan Details");dialog.geometry("1040x620")
        ttk.Label(dialog,text=f"{local_time(scan['observed_at'])} — {scan['source_tool']} — {len(scan['access_points'])} BSSIDs\nFreshness: {scan['freshness']}\nWarnings: {'; '.join(scan['warnings']) or 'None reported'}",wraplength=980).pack(anchor="w",padx=12,pady=12)
        table=tree(dialog,["Network Name","BSSID","Security","Source"],[220,180,220,150])
        for i,ap in enumerate(scan["access_points"]):table.insert("","end",iid=str(i),values=(ap["ssid"] or "Hidden",ap["bssid"],ap["security"].get("protocol","Unknown"),ap["source_tool"]))
        def details():
            selected=table.selection()
            if selected:
                ap=AccessPoint(**scan["access_points"][int(selected[0])]);detail_dialog(dialog,"Saved Network Details",network_details(ap,scan["freshness"]),raw=ap.to_dict())
        ttk.Button(dialog,text="Network Details",command=details).pack(pady=8)
    def compare_scans(self):
        ids=self.scans.selection()
        if len(ids)!=2:messagebox.showinfo("Compare scans","Select two scans in the Scan History tab.",parent=self);return
        before,after=sorted((self.scan_rows[i] for i in ids),key=lambda r:r["observed_at"])
        a={ap["bssid"]:ap for ap in before["access_points"]};b={ap["bssid"]:ap for ap in after["access_points"]}
        dialog=tk.Toplevel(self);dialog.title("Scan Observation Comparison");dialog.geometry("900x560")
        ttk.Label(dialog,text="Different sources, cache and radio visibility may change results. This is not attack detection.",wraplength=850).pack(padx=12,pady=12)
        table=tree(dialog,["Network / BSSID","Previous Observation","Current Observation","Change"],[300,150,150,190])
        for key in sorted(a.keys()|b.keys()):
            change="Newly observed" if key not in a else "Not observed again" if key not in b else "Metadata differs" if a[key]["security"]!=b[key]["security"] else "Unchanged"
            table.insert("","end",values=((b.get(key) or a[key])["ssid"]+" / "+key,"Observed" if key in a else "Not observed","Observed" if key in b else "Not observed",change))
