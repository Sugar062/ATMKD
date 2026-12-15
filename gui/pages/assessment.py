"""Unified analysis flow, readable overview and evidence-backed technical detail."""
from __future__ import annotations
import copy
import json
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog
from secure_wave.ai.prompt import build_payload, payload_hash
from secure_wave.ai.provider import ProviderSettings
from secure_wave.application.presentation import overview, field_label, rule_name, value_text, local_time
from secure_wave.domain.models import identifier
from secure_wave.normalization.evidence import BOOL_FIELDS, FIELDS, PROTOCOLS, make_evidence, merge, resolve_field, snapshot_for, EvidenceView
from secure_wave.importers.metadata import preview_file, import_evidence
from gui.components import Page, tree, DocumentView, Tooltip, text_dialog, detail_dialog


def overview_parts(bundle):
    o=overview(bundle)
    parts=[(o["network"],"title"),(o["mode"]+"  |  "+o["result"],"risk" if o["risks"] else "heading"),
           ("Assessment Completeness: "+o["completeness"],"body"),(o["partial_warning"],"review"),
           ("Security Strengths","heading")]
    if not o["strengths"]:parts.append(("No positive requirement checks could be established yet.","muted"))
    for item in o["strengths"]:parts.extend([(item["title"],"positive"),(item["text"],"body")])
    parts.append(("Detected Risks","heading"))
    if not o["risks"]:parts.append(("No risk findings in the evaluated data." if bundle["result"]["assessment_status"]!="Insufficient Evidence" else "There is not enough meaningful evidence for a risk conclusion.","muted"))
    for item in o["risks"]:
        parts.extend([(item["severity"].title()+" Risk — "+item["title"],"risk"),("What was detected: "+item["detected"],"body"),
            ("Why it matters: "+item["why"],"body"),("What to do: "+item["action"],"body"),(item["basis"],"muted")])
    parts.append(("Recommended Improvements","heading"))
    if not o["improvements"]:parts.append(("No additional hardening recommendation was identified in the evaluated data.","muted"))
    for item in o["improvements"]:parts.extend([(item["title"],"review"),(item["text"]+" "+item["action"],"body")])
    if o["observations"]:
        parts.append(("Settings to Review / Observations","heading"))
        for item in o["observations"]:parts.extend([(item["title"],"review"),(item["text"]+" "+item["action"],"body")])
    parts.append(("Missing Information","heading"))
    parts.extend(("• "+item,"muted") for item in o["missing"])
    if not o["missing"]:parts.append(("No missing fields required by the evaluated checks.","body"))
    if o["conflicts"]:parts.extend([("Conflicting Information","heading"),("Conflicting sources need review: "+", ".join(o["conflicts"]),"review")])
    parts.extend([("AI Analysis — "+o["ai_status"],"heading")])
    parts.extend((line,"body") for line in o["ai_text"])
    if not o["ai_text"]:parts.append(("Rules are available independently. AI was skipped or is unavailable; you can retry AI separately without rescanning.","muted"))
    parts.append(("Recommended Actions","heading"))
    parts.extend((str(i)+". "+item,"body") for i,item in enumerate(o["actions"],1))
    if not o["actions"]:parts.append(("Continue to keep the router and devices updated; verify settings outside this assessment scope.","body"))
    parts.append(("Assessment Limitations","heading"));parts.extend((item,"muted") for item in o["limitations"])
    return parts


class AssessmentPage(Page):
    def __init__(self,parent,app):
        super().__init__(parent,app,"Legacy Configuration Tools")
        self.analyze_button=self.button("Analyze Network",self.analyze)
        self.button("Manual Input",self.manual);self.button("Import Data",self.import_data)
        self.button("View Evidence",self.evidence);self.button("Retry AI Analysis",self.retry_ai)
        self.button("Create Manual Target",self.manual_target)
        options=ttk.Frame(self);options.pack(fill="x",padx=12,pady=7)
        ttk.Label(options,text="Assessment mode:").pack(side="left")
        self.mode=tk.StringVar(value="Quick Assessment")
        mode=ttk.Combobox(options,textvariable=self.mode,values=["Quick Assessment","Advanced Assessment"],state="readonly",width=22)
        mode.pack(side="left",padx=6);mode.bind("<<ComboboxSelected>>",self.mode_changed)
        Tooltip(mode,"Quick checks 9 scan-based rules. Advanced considers all 18 rules and accepts optional router settings. Unknown settings may be left blank.")
        ttk.Label(options,text="Network use:").pack(side="left",padx=(10,0))
        self.context=tk.StringVar(value="Not specified")
        context=ttk.Combobox(options,textvariable=self.context,values=["Not specified","Home","Public","Small office"],state="readonly",width=15)
        context.pack(side="left",padx=6);context.bind("<<ComboboxSelected>>",self.context_changed)
        Tooltip(context,"Optional context for recommendations. It does not lower a known technical risk.")
        self.include_ai=tk.BooleanVar(value=bool(app.service.repository.provider_settings()))
        ttk.Checkbutton(options,text="Include AI Analysis",variable=self.include_ai).pack(side="left",padx=10)
        ttk.Label(self,text="Quick: 9 checks from scan data. Advanced: 18 checks with optional configuration. No password is ever requested.",style="Hint.TLabel",wraplength=950).pack(anchor="w",padx=12,pady=4)
        self.target_label=ttk.Label(self,wraplength=950);self.target_label.pack(anchor="w",padx=12,pady=5)
        self.tabs=ttk.Notebook(self);self.tabs.pack(fill="both",expand=True,padx=12,pady=7)
        self.overview=DocumentView(self.tabs);self.tabs.add(self.overview,text="Overview")
        technical=ttk.Frame(self.tabs);self.tabs.add(technical,text="Technical Details")
        self.table=tree(technical,["Rule ID","Rule Name","Finding Type","Status","Severity"],[140,260,105,140,70])
        self.table.bind("<<TreeviewSelect>>",lambda e:self.rule_details())
        self.detail=DocumentView(technical,height=8);self.detail.pack(fill="both",expand=True,padx=10,pady=5)
        ttk.Label(technical,text="PASS = this condition met. Hardening/Observation PASS is informational. Gray = unknown or out of scope; not a safety verdict.",style="Hint.TLabel",wraplength=920).pack(anchor="w",padx=12,pady=5)
        self.analysis_in_progress=False;self.refresh()

    def bundle(self):
        if self.app.result:return self.app.service.repository.assessment(self.app.result["assessment_id"])
        return None

    def refresh(self):
        s=self.app.snapshot;self.table.delete(*self.table.get_children())
        if not s:
            self.target_label.configure(text="No network selected.")
            self.overview.set([("Choose a network to get started","title"),("Scan nearby Wi-Fi and select Analyze Selected, or create a manual target to use known router settings.","body")]);return
        self.mode.set(s["assessment_mode"].title()+" Assessment")
        self.context.set({"unknown":"Not specified","home":"Home","public":"Public","small_office":"Small office"}[s["scope"]["usage_context"]])
        self.target_label.configure(text=f"Network: {s['target']['ssid_display'] or 'Hidden / manual'}   |   {s['target']['bssid'] or 'No BSSID supplied'}   |   {len(s['evidence'])} evidence records")
        if self.app.result:
            bundle=self.bundle();self.overview.set(overview_parts(bundle))
            for r in self.app.result["rules"]:
                tag="risk" if r["status"]=="FAIL" else "positive" if r["status"]=="PASS" and r["finding_type"]=="requirement" else "review" if r["status"]=="PASS" else "unknown"
                self.table.insert("","end",iid=r["rule_id"],values=(r["rule_id"],rule_name(r),r["finding_type"].title(),r["status"].replace("_"," "),r["severity"] or "Not a risk rating"),tags=(tag,))
            self.status.set("Completed — "+overview(bundle)["result"]+". Saved to Assessment History.")
        else:
            self.overview.set([("Ready to Analyze Network","title"),("Choose Quick or Advanced, then press Analyze Network.","body"),
                ("No evidence has been added yet. Creating a manual target only creates its identity; use Manual Input or Import Data to add observations." if not s["evidence"] else "Available evidence is ready. You may leave unknown administrative settings blank.","review"),
                ("Security Rules work offline. AI is optional and always needs confirmation before data leaves this computer.","body")])
            self.status.set("Ready. Add optional data or analyze the available evidence.")

    def rule_details(self):
        selected=self.table.selection()
        if not selected or not self.app.result:return
        r=next(r for r in self.app.result["rules"] if r["rule_id"]==selected[0]);s=self.app.snapshot
        parts=[(rule_name(r)+" — "+r["status"].replace("_"," "),"heading"),(r["description"],"body"),
               ("Recommendation: "+r["recommendation"],"body"),("Evidence used","heading")]
        used=[e for e in s["evidence"] if e["evidence_id"] in r["evidence_ids"]]
        parts.extend((f"{e['evidence_id']} — {field_label(e['field_name'])}: {value_text(e['normalized_value'])}; {e['source_tool']}; {e['information_basis']}/{e['verification_status']}; {local_time(e['observed_at'])}","body") for e in used)
        if not used:parts.append(("No applicable known evidence. Inspect the explanation and missing fields.","muted"))
        parts.extend([("Missing: "+", ".join(field_label(f) for f in r["missing_fields"]),"muted"),("Conflicting: "+", ".join(field_label(f) for f in r["conflicting_fields"]),"review"),
                      ("References: "+", ".join(r["reference_ids"]),"body")]);self.detail.set(parts)

    def mode_changed(self,event=None):
        s=self.app.snapshot
        if not s or not self.editable():self.refresh();return
        mode="advanced" if self.mode.get().startswith("Advanced") else "quick"
        if mode=="quick" and any(e["source_type"]!="automatically_observed" for e in s["evidence"]):
            if not messagebox.askyesno("Quick scope","Exclude manual/imported evidence from the working Quick snapshot? Saved history is unchanged.",parent=self):self.refresh();return
        s=copy.deepcopy(s);s["assessment_mode"]=mode;s["scope"]["administration"]=mode=="advanced";s["snapshot_id"]=identifier("snapshot")
        if mode=="quick":s["evidence"]=[e for e in s["evidence"] if e["source_type"]=="automatically_observed" and e["information_basis"]=="observed"];s["field_resolutions"]=[]
        self.change_snapshot(s);self.refresh()

    def ensure_advanced(self):
        if not self.app.snapshot:messagebox.showinfo("Select network","Choose a scanned network or create a manual target first.",parent=self);return False
        if self.app.snapshot["assessment_mode"]!="advanced":
            self.mode.set("Advanced Assessment");self.mode_changed()
        return True

    def context_changed(self,event=None):
        if self.app.snapshot and self.editable():
            s=copy.deepcopy(self.app.snapshot);s["scope"]["usage_context"]={"Not specified":"unknown","Home":"home","Public":"public","Small office":"small_office"}[self.context.get()];s["snapshot_id"]=identifier("snapshot");self.change_snapshot(s)
        self.refresh()

    def manual_target(self):
        if not self.editable():return
        name=simpledialog.askstring("Manual Target","Network label (no credentials):",parent=self)
        if name is None:return
        bssid=simpledialog.askstring("Manual Target","BSSID if known; leave empty if unavailable:",parent=self)
        from secure_wave.normalization.evidence import MAC
        if bssid and not MAC.fullmatch(bssid.upper()):messagebox.showerror("BSSID","Use AA:BB:CC:DD:EE:FF.",parent=self);return
        s=snapshot_for(mode="advanced");s["target"]["ssid_display"]=name[:256];s["target"]["bssid"]=bssid.upper() if bssid else None
        self.change_snapshot(s);self.refresh()

    def analyze(self):
        if self.analysis_in_progress or not self.app.snapshot or not self.editable():return
        self.analysis_in_progress=True;snapshot=copy.deepcopy(self.app.snapshot)
        def done(result):
            self.app.result=result;self.app.ai_analysis=None;self.refresh();self.tabs.select(self.overview)
            if self.include_ai.get():self._ai_step()
            else:self.app.service.record_ai_status(result,"skipped","Include AI Analysis was disabled.");self._completed()
        def failed(exc):
            self.analysis_in_progress=False;messagebox.showerror("Assessment failed",str(exc),parent=self)
        if not self.run(lambda:self.app.service.assess(snapshot,self.worker.report),done,error=failed,stage="Preparing Data"):self.analysis_in_progress=False

    assess=analyze  # Existing developer smoke entrypoint remains valid.

    def _completed(self):
        self.analysis_in_progress=False;self.refresh();self.tabs.select(self.overview)

    def _ai_step(self):
        config=self.app.service.repository.provider_settings()
        if not config:
            self.app.service.record_ai_status(self.app.result,"unavailable","Provider not configured; Security Rules completed.");self._completed();return
        s,r=copy.deepcopy(self.app.snapshot),copy.deepcopy(self.app.result)
        p=build_payload(s,r);settings=ProviderSettings(**config)
        self.progress.stop();self.status.set("Waiting for AI Confirmation")
        if not self.confirm_ai_request(p,settings):
            self.app.service.record_ai_status(r,"skipped","User declined AI confirmation.");self._completed();return
        def done(analysis):self.app.ai_analysis=analysis;self._completed()
        def failed(exc):
            self.analysis_in_progress=False;self.refresh();self.tabs.select(self.overview)
            self.status.set("AI Analysis Unavailable — Security Rules are saved. Retry AI separately if desired.")
            messagebox.showwarning("AI unavailable",str(exc),parent=self)
        self.run(lambda:self.app.service.analyze_ai(s,r,payload_hash(p),self.worker.report),done,error=failed,stage="Analyzing with AI")

    def confirm_ai_request(self,p,settings):
        s=self.app.snapshot
        groups=[("Destination",[("Provider",settings.name),("Protocol",settings.api_protocol),("Model",settings.model),("Endpoint",settings.endpoint)]),
                ("Data to send",[("Network identity","Hidden: SSID, BSSID, MAC, IP, hostname, raw capture and notes are excluded."),
                  ("Scope",s["assessment_mode"].title()+" Assessment"),("Evidence fields",", ".join(field_label(e["field_name"]) for e in p["evidence"])),
                  ("Rule results",str(len(p["rules"]))+" deterministic checks and their source references"),
                  ("Cost","One inference request after confirmation. It may incur charges; no automatic retry or protocol switch.")])]
        dialog=detail_dialog(self,"Review AI request",groups,raw=p)
        approved=[]
        def send():approved.append(True);dialog.destroy()
        ttk.Button(dialog,text="Send This Analysis",command=send).pack(side="left",padx=10,pady=8)
        dialog.transient(self.winfo_toplevel());dialog.grab_set();self.wait_window(dialog)
        return bool(approved)

    def retry_ai(self):
        if self.analysis_in_progress or not self.app.result or not self.editable():return
        self.analysis_in_progress=True;self._ai_step()

    ai=retry_ai

    def manual(self):
        if self.editable() and self.ensure_advanced():ManualDialog(self)
    def import_data(self):
        if self.editable() and self.ensure_advanced():ImportDialog(self)
    def evidence(self):
        if self.app.snapshot and self.editable():EvidenceDialog(self)


GROUPS={
 "Wi-Fi Security Details":"protocol pairwise_ciphers group_cipher cipher_suites_complete pmf_capable pmf_required require_wpa3_only",
 "Wi-Fi Password Policy":"password_type password_unique_nondefault password_min_length password_avoids_common",
 "Router Administration":"management_in_scope admin_shared_factory_credentials admin_web_enabled admin_transport",
 "WPS Settings":"wps_supported wps_pin_enabled",
 "Firmware and Updates":"router_model firmware_version firmware_status_source firmware_supported security_updates_current security_update_pending",
 "Guest Network":"guest_enabled guest_isolation", "Network Isolation":"client_isolation_required client_isolation_enabled",
 "Remote Management":"wan_admin_supported wan_admin_enabled wan_admin_needed wan_admin_source_restricted",
 "Enterprise Authentication":"eap_method enterprise_server_validation enterprise_trust_restricted"}
FIELD_HINTS={
 "password_min_length":"Project policy is at least 12 characters. Enter the minimum required by your policy, never the actual passphrase.",
 "password_unique_nondefault":"Is the Wi-Fi passphrase unique to this network and different from shared/default passwords?",
 "password_avoids_common":"Does the declared policy avoid common words, predictable patterns and known weak choices?",
 "admin_shared_factory_credentials":"Yes only for a shared, publicly known factory credential. A unique per-device factory credential is different.",
 "admin_transport":"Choose HTTPS/HTTP from the router's local administration configuration. Do not enter a login URL with credentials.",
 "wps_pin_enabled":"Check the external PIN registrar setting. WPS advertisement or push-button support does not establish PIN status.",
 "cipher_suites_complete":"Yes only when the supplied pairwise and group lists represent all configured data ciphers.",
 "guest_isolation":"Can guests reach the private/internal network? Select Yes here only if guest/internal separation is enabled.",
 "client_isolation_required":"Is isolation needed for your intended untrusted-client environment? Not every home requires it.",
 "enterprise_server_validation":"Client EAP certificate validation must be checked on the authorized client configuration, not inferred from a beacon.",
 "firmware_status_source":"Vendor advisory/support page or local configuration source; do not include secrets or login URLs."}


class ManualDialog(tk.Toplevel):
    def __init__(self,page):
        super().__init__(page);self.page=page;self.title("Optional Advanced Settings — No Actual Passwords");self.geometry("900x640");self.minsize(720,480)
        ttk.Label(self,text="Provide only settings you know. Unknown fields can be skipped; a reported setting is not automatically verified.",wraplength=820).pack(padx=12,pady=10)
        notebook=ttk.Notebook(self);notebook.pack(fill="both",expand=True,padx=12,pady=5);self.values={}
        group=tk.StringVar(value=list(GROUPS)[0])
        selector=ttk.Combobox(self,textvariable=group,values=list(GROUPS),state="readonly",width=40)
        selector.pack(before=notebook,anchor="w",padx=14,pady=4)
        selector.bind("<<ComboboxSelected>>",lambda e:notebook.select(list(GROUPS).index(group.get())))
        # Fewer tabs are visible at once; Tk scrolls the tab strip without a new GUI library.
        for label,fields in GROUPS.items():
            form=ttk.Frame(notebook,padding=10);notebook.add(form,text=label)
            for row,name in enumerate(fields.split()):
                ttk.Label(form,text=field_label(name),wraplength=340).grid(row=row*2,column=0,sticky="w",padx=5,pady=6)
                var=tk.StringVar(value="Unknown");self.values[name]=var;choices=["Unknown","Not Applicable"]
                if name in BOOL_FIELDS:choices += ["Yes","No"]
                elif name=="protocol":choices += sorted(PROTOCOLS)
                elif name=="admin_transport":choices += ["HTTP","HTTPS","OTHER"]
                elif name=="eap_method":choices += ["EAP-TLS","PEAP","EAP-TTLS","OTHER"]
                elif name=="password_type":choices += ["passphrase","raw_psk"]
                fixed=name in BOOL_FIELDS or name in {"protocol","admin_transport","eap_method","password_type"}
                entry=ttk.Combobox(form,textvariable=var,values=choices,state="readonly" if fixed else "normal",width=36)
                entry.grid(row=row*2,column=1,sticky="ew",padx=5,pady=6)
                hint=FIELD_HINTS.get(name,"Use the router/client setting or a trusted source. Leave Unknown if not established. Lists use semicolons, for example CCMP;GCMP.")
                Tooltip(entry,hint);ttk.Label(form,text=hint,style="Hint.TLabel",wraplength=750).grid(row=row*2+1,column=0,columnspan=2,sticky="w",padx=5)
            form.columnconfigure(1,weight=1)
        self.verified=tk.BooleanVar(value=False);self.notes=tk.StringVar()
        ttk.Checkbutton(self,text="I verified the supplied fields against a reliable configuration source",variable=self.verified).pack(anchor="w",padx=14,pady=4)
        ttk.Label(self,text="Source / verification note (no credentials):").pack(anchor="w",padx=14)
        ttk.Entry(self,textvariable=self.notes).pack(fill="x",padx=14,pady=4)
        ttk.Button(self,text="Preview and Add Evidence",command=self.save).pack(pady=10)
    def save(self):
        if not self.page.editable():return
        try:
            s=self.page.app.snapshot;additions=[]
            for field,var in self.values.items():
                value=var.get().strip()
                if value in {"","Unknown"}:continue
                na=value=="Not Applicable"
                value={"Yes":True,"No":False}.get(value,value)
                additions.append(make_evidence(s["target"]["target_id"],field,None if na else value,source="manually_provided",tool="Router configuration form",basis="reported",verification="verified" if self.verified.get() else "unverified",notes=self.notes.get(),availability="not_applicable" if na else None))
            if not additions:messagebox.showinfo("No evidence added","All fields are Unknown. Choose known settings or cancel; creating a target does not add configuration evidence.",parent=self);return
            preview="\n".join(field_label(e["field_name"])+": "+value_text(e["normalized_value"])+" (reported, "+e["verification_status"]+")" for e in additions)
            if text_dialog(self,"Confirm reported configuration",preview,confirm=True):
                self.page.change_snapshot(merge(s,additions));self.page.refresh();self.destroy()
        except Exception as exc:messagebox.showerror("Invalid configuration",str(exc),parent=self)


class ImportDialog(tk.Toplevel):
    def __init__(self,page):
        super().__init__(page);self.title("Import Configuration Evidence");self.geometry("1000x600");self.page=page
        self.protocol("WM_DELETE_WINDOW",self.close)
        self.panel=Page(self,page.app,"Select File → Preview → Confirm Target → Import");self.panel.pack(fill="both",expand=True)
        self.panel.button("Select File",self.select_file);self.panel.button("Confirm Target and Import",self.confirm)
        self.table=tree(self.panel,["Target BSSID","Setting","Value","Observation Time","Basis"]);self.rows=[]
        self.panel.status.set("CSV, JSON, PCAP or PCAPNG; at most 10 MB. Raw captures are never sent to AI.")
    def close(self):
        if self.panel.worker.busy:
            messagebox.showinfo("Import in progress","Wait for the bounded import operation to finish before closing.",parent=self);return
        self.destroy()
    def select_file(self):
        path=filedialog.askopenfilename(parent=self,filetypes=[("Metadata / capture","*.csv *.json *.pcap *.pcapng")])
        if not path:return
        if path.lower().endswith((".pcap", ".pcapng")):
            app = self.page.app
            self.destroy()
            app.show_page("Import & Capture")
            app._pages["Import & Capture"].open_capture(path)
            return
        mapping=None
        if path.lower().endswith(".csv") and messagebox.askyesno("CSV mapping","Use custom column names? Choose No for the documented five-column format.",parent=self):
            mapping={}
            for name in ("bssid","field_name","value","observed_at","information_basis"):
                column=simpledialog.askstring("Map CSV column","Source column for "+field_label(name)+":",parent=self)
                if not column:return
                mapping[name]=column
        def done(rows):
            self.rows=rows;self.table.delete(*self.table.get_children())
            for i,r in enumerate(rows):self.table.insert("","end",iid=str(i),values=(r["bssid"],field_label(r["field_name"]),value_text(r["value"]),local_time(r["observed_at"]),r["information_basis"]))
            self.panel.status.set(f"Validated {len(rows)} records. Confirm the selected network and observation times before import.")
        self.panel.run(lambda:preview_file(path,mapping),done,stage="Validating and extracting metadata")
    def confirm(self):
        if not self.rows or not self.page.editable():return
        s=self.page.app.snapshot;selected=[r for r in self.rows if r["bssid"]==s["target"]["bssid"]];skipped=len(self.rows)-len(selected)
        if not selected:messagebox.showwarning("0 evidence imported","No records match the selected target BSSID. Confirm the target or select a matching file; no evidence was added.",parent=self);return
        text=f"Selected network: {s['target']['ssid_display'] or 'Manual / hidden'}\nBSSID: {s['target']['bssid']}\nMatched records: {len(selected)}\nSkipped other-network records: {skipped}\nObservation time range: {local_time(min(r['observed_at'] for r in selected))} to {local_time(max(r['observed_at'] for r in selected))}\n\nConfirm this target and the previewed data?"
        if not text_dialog(self,"Confirm Target",text,confirm=True):return
        try:
            evidence=import_evidence(selected,s,confirmed=True);merged=merge(s,evidence);view=EvidenceView(merged)
            for field in {e["field_name"] for e in evidence}:view.get(field)
            self.page.change_snapshot(merged);self.page.refresh()
            detail_dialog(self.page,"Import Complete",[("Import summary",[("Imported evidence",len(evidence)),("Selected Network",s["target"]["ssid_display"] or "Manual / hidden"),
                ("Matched records",len(selected)),("Skipped records",skipped),("Missing imported values",len(view.missing)),("Conflicting fields",", ".join(field_label(f) for f in view.conflicts) or "None"),
                ("Warning","Imported reported settings remain unverified. Retained conflicts require review; existing evidence was not overwritten.")])])
            self.destroy()
        except Exception as exc:messagebox.showerror("Import rejected",str(exc),parent=self)


class EvidenceDialog(tk.Toplevel):
    def __init__(self,page):
        super().__init__(page);self.page=page;self.title("Evidence Sources — Original Values Retained");self.geometry("1050x590")
        self.table=tree(self,["Setting","Value","Basis","Verification","Observation Time","Source"],selectmode="extended")
        for e in page.app.snapshot["evidence"]:self.table.insert("","end",iid=e["evidence_id"],values=(field_label(e["field_name"]),value_text(e["normalized_value"]),e["information_basis"],e["verification_status"],local_time(e["observed_at"]),e["source_tool"]))
        ttk.Button(self,text="View Evidence Details",command=self.details).pack(side="left",padx=12,pady=10)
        ttk.Button(self,text="Resolve Field Using Selection",command=self.resolve).pack(side="left",padx=8,pady=10)
    def details(self):
        ids=set(self.table.selection())
        rows=[e for e in self.page.app.snapshot["evidence"] if e["evidence_id"] in ids]
        detail_dialog(self,"Evidence Details",[(field_label(e["field_name"]),[("Value",value_text(e["normalized_value"])),("Source",e["source_tool"]),("Basis / verification",e["information_basis"]+" / "+e["verification_status"]),("Time",local_time(e["observed_at"])),("Verification note",e["notes"] or "Not provided")]) for e in rows],raw={"evidence":rows})
    def resolve(self):
        if not self.page.editable():return
        ids=list(self.table.selection());fields={e["field_name"] for e in self.page.app.snapshot["evidence"] if e["evidence_id"] in ids}
        if len(fields)!=1:messagebox.showinfo("Select one setting","Choose one or more agreeing evidence rows for a single setting.",parent=self);return
        reason=simpledialog.askstring("Resolution reason","Why should this source be used? Other evidence is retained.",parent=self)
        if reason:
            try:self.page.change_snapshot(resolve_field(self.page.app.snapshot,fields.pop(),ids,reason));self.page.refresh();self.destroy()
            except Exception as exc:messagebox.showerror("Cannot resolve",str(exc),parent=self)
