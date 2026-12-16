"""Nearby network list and grouped metadata, with raw data explicitly optional."""
from dataclasses import asdict
import platform
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox
from application.wifi_evidence.workflow import assess
from secure_wave.collectors.netsh_scanner import scan_netsh
from secure_wave.normalization.evidence import snapshot_for
from secure_wave.application.presentation import local_time, value_text
from gui.components import Page, tree, detail_dialog, Tooltip
from gui.assessment_dialog import assessment_dialog

PHY={1:"FHSS",2:"DSSS",3:"Infrared PHY",4:"802.11a / OFDM",5:"802.11b / HR-DSSS",6:"802.11g / ERP",
     7:"802.11n / HT",8:"802.11ac / VHT",9:"802.11ad / DMG",10:"802.11ax / HE",11:"802.11be / EHT"}


def standard(ap):
    return PHY.get(ap.metadata.get("phy_type"),ap.metadata.get("radio_type") or "Unknown")


def network_details(ap,freshness="Unknown"):
    m,s=ap.metadata,ap.security
    return [("General Information",[("Network name",ap.ssid or "Hidden SSID"),("BSSID",ap.bssid),
             ("Frequency band",m.get("band") or "Unknown"),("Frequency",str(m["frequency_mhz"])+" MHz" if m.get("frequency_mhz") else "Unknown"),
             ("Channel",m.get("channel") or "Unknown"),("Wi-Fi standard / advertised PHY",standard(ap))]),
            ("Security Information",[("Security protocol",s.get("protocol","Unknown")),
             ("Authentication",value_text(s.get("akm_suites")) if s.get("akm_suites") else m.get("authentication_summary") or "Unknown"),
             ("Device-to-router encryption",value_text(s.get("pairwise_ciphers"))),
             ("Broadcast/group encryption",value_text(s.get("group_cipher"))),
             ("Encryption summary",s.get("cipher_summary") or m.get("encryption_summary") or "Not available"),
             ("PMF supported",value_text(s.get("pmf_capable"))),("PMF required",value_text(s.get("pmf_required"))),
             ("WPS advertisement",value_text(s.get("wps_advertised"))),
             ("Meaning","Unknown is not Disabled. WPS advertisement does not prove PIN setup is active. Summary encryption does not establish all cipher suites.")]),
            ("Signal Information",[("RSSI",str(m["rssi_dbm"])+" dBm" if m.get("rssi_dbm") is not None else "Not provided"),
             ("Signal quality",str(m["signal_percent"])+" %" if m.get("signal_percent") is not None else "Not provided"),
             ("Meaning","Signal quality is a percentage; RSSI is measured power. Neither is a security risk rating.")]),
            ("Data Source",[("Scanner",ap.source_tool),("Interface",ap.interface_id),("Observation time",local_time(ap.observed_at)),
             ("Freshness",freshness),("Warnings","; ".join(ap.warnings) or "None reported")])]


class WifiNetworksPage(Page):
    def __init__(self,parent,app):
        super().__init__(parent,app,"Wi-Fi Scanner")
        self.linux = platform.system() == "Linux"
        if self.linux:
            self.button("Start Assessment", self.start_assessment).configure(style="Accent.TButton")
            self.duration = tk.StringVar(value="60")
        self.button("Scan Networks",self.scan)
        self.button("Refresh Adapters" if self.linux else "Netsh Fallback",self.load_adapters if self.linux else self.netsh)
        self.button("Network Details",self.details)
        if not self.linux:
            self.button("Analyze Selected", self.choose)
        self.interface=tk.StringVar(value="Select adapter" if self.linux else "All interfaces")
        row=ttk.Frame(self);row.pack(fill="x",padx=12,pady=6)
        ttk.Label(row,text="Wi-Fi adapter:").pack(side="left")
        self.interfaces=ttk.Combobox(row,textvariable=self.interface,values=["All interfaces"],state="readonly",width=62);self.interfaces.pack(side="left",padx=8)
        Tooltip(self.interfaces,"Linux: a single USB adapter is selected automatically. Capture never selects an internal card." if self.linux else "All interfaces enables Native Wi-Fi with Netsh fallback. A specific adapter uses its Native interface ID.")
        self.query=tk.StringVar();ttk.Label(row,text="Search:").pack(side="left",padx=(12,4));ttk.Entry(row,textvariable=self.query,width=24).pack(side="left",fill="x",expand=True)
        self.query.trace_add("write",lambda *_:self.refresh())
        self.table=tree(self,["Network Name","BSSID","Security","Encryption","Signal Strength","Band","Channel","Wi-Fi Standard","Frequency MHz","Authentication / Flags","Last Seen","Data Source"],[170,150,165,110,115,90,70,140,110,220,160,100])
        for column in self.table["columns"]:
            self.table.heading(column, command=lambda c=column: self.sort(c))
        self.table.bind("<Double-1>",lambda e:self.details())
        actions = ttk.Frame(self)
        actions.pack(fill="x", padx=12, pady=5)
        ttk.Button(actions, text="Cancel Operation", command=self.worker.cancel.set).pack(side="left")
        if self.linux:
            ttk.Label(actions, text="Capture duration (s)").pack(side="left", padx=(12, 4))
            ttk.Spinbox(actions, from_=1, to=300, textvariable=self.duration, width=6).pack(side="left")
            ttk.Button(actions, text="Adapter Details", command=self.adapter_details).pack(side="left")
            ttk.Button(actions, text="Import & Capture", command=self.choose).pack(side="left")
            self.interfaces.bind("<<ComboboxSelected>>", self.reset_scan)
        self.adapter_status=tk.StringVar(value="USB Detected — select a USB adapter" )
        if self.linux:
            ttk.Label(self,textvariable=self.adapter_status,wraplength=950).pack(anchor="w",padx=12,pady=4)
            self.after(100,self._adapter_controls)
        self.refresh()
    def _adapter_controls(self):
        if not self.winfo_exists(): return
        ident=self.interface.get().split(" | ",1)[0]
        adapter=next((a for a in self.app.linux_adapters if a['id']==ident and a['bus']=='USB'),None)
        valid=adapter is not None and adapter.get('monitor_supported',False) and (Path('/sys/class/net')/ident).exists()
        busy=bool(self.app.job_owner)
        self.interfaces.configure(state='disabled' if busy else 'readonly')
        if not valid and not busy:
            self.adapter_status.set('USB not detected — select or reconnect a monitor-capable USB')
        if busy and self.app.job_owner is not self:
            self.adapter_status.set('Adapter Busy')
        elif busy:
            stage=self.status.get()
            if 'Checking Monitor RX' in stage: self.adapter_status.set('Checking Monitor RX')
            elif 'Monitor RX Verified' in stage: self.adapter_status.set('Monitor RX Verified — current check only')
            elif 'recover' in stage.lower(): self.adapter_status.set('Recovering Adapter')
            else: self.adapter_status.set('Adapter Busy — '+stage)
        self.after(200,self._adapter_controls)

    def choose_partial(self):
        dialog=tk.Toplevel(self);dialog.title('Complete evidence unavailable');dialog.transient(self.winfo_toplevel())
        answer=['cancel']
        ttk.Label(dialog,text='Complete Assessment could not be collected.\nPassive evidence is unavailable.',padding=16).pack()
        def choose(value):
            answer[0]=value
            dialog.destroy()
        for label,value in [('Retry Collection','retry'),('Continue with Connected-only Evidence','partial'),('Cancel Assessment','cancel')]:
            button=ttk.Button(dialog,text=label,command=lambda v=value:choose(v));button.pack(fill='x',padx=16,pady=4)
            if value=='retry' and getattr(self,'_partial_retries',0)>=1: button.state(['disabled'])
        def cancel_check():
            if self.worker.cancel.is_set() or self.app.closing: choose('cancel')
            elif dialog.winfo_exists(): dialog.after(100,cancel_check)
        dialog.protocol('WM_DELETE_WINDOW',lambda:choose('cancel'));dialog.grab_set();dialog.after(100,cancel_check)
        self.wait_window(dialog)
        if answer[0]=='retry': self._partial_retries=getattr(self,'_partial_retries',0)+1
        return answer[0]

    def sort(self, column):
        rows = self.table.get_children()
        reverse = getattr(self, "sort_column", None) == column and not getattr(self, "sort_reverse", False)
        def key(row):
            value = self.table.set(row, column)
            try: return (0, float(value.split()[0]))
            except (ValueError, IndexError): return (1, value.casefold())
        for index, row in enumerate(sorted(rows, key=key, reverse=reverse)):
            self.table.move(row, "", index)
        self.sort_column, self.sort_reverse = column, reverse
    def load_adapters(self):
        from collector.linux import discover_adapters
        def loaded(adapters):
            self.app.linux_adapters = adapters
            self.interfaces.configure(values=[a["id"]+" | "+a["bus"]+" | "+a["description"] for a in adapters])
            self.reset_scan()
            usb = [i for i, adapter in enumerate(adapters) if adapter["bus"] == "USB"]
            if len(usb) == 1 and not self.app.closing and not self.worker.cancel.is_set():
                self.interfaces.current(usb[0])
                self.scan()
            else:
                self.interface.set("Select adapter")
                self.status.set("Select a permitted USB adapter and scan." if usb else
                                "No Wi-Fi USB adapter found. Connect one and refresh adapters.")
        self.run(lambda: discover_adapters(self.worker.cancel), loaded, stage="Detecting Linux Wi-Fi adapters")
    def reset_scan(self, event=None):
        self.app.selected_adapter = self.app.selected_ap = self.app.scan_result = None
        if hasattr(self,"adapter_status"): self.adapter_status.set("USB Detected — reception not verified")
        self.refresh()

    def adapter_details(self):
        ident = self.interface.get().split(" | ", 1)[0]
        adapter = next((a for a in self.app.linux_adapters if a["id"] == ident), None)
        if adapter:
            detail_dialog(self, "Adapter Details", [("Local adapter (not exported)", [(k, str(v)) for k,v in adapter.items()])], raw=adapter)
    def scan(self):
        chosen=self.interface.get();ident=None if chosen=="All interfaces" else chosen.split(" | ",1)[0]
        if self.linux:
            if not self.editable():
                return
            if not any(a["id"] == ident and a["bus"] == "USB" for a in self.app.linux_adapters):
                self.status.set("Select a Wi-Fi USB adapter.")
                return
            self.reset_scan()
        if self.linux:
            from collector.recovery import scan_with_recovery
            def collect():
                result=scan_with_recovery(ident,self.worker.cancel,self.worker.report)
                if self.worker.cancel.is_set(): raise InterruptedError('Scan cancelled')
                self.app.service.repository.save_scan(asdict(result))
                return result
            self.run(collect,self.scanned,stage='Checking adapter...')
        else:
            self.run(lambda:self.app.service.scan(ident,self.worker.cancel),self.scanned,stage="Scanning Networks")
    def netsh(self):
        def collect():
            result=scan_netsh();self.app.service.repository.save_scan(asdict(result));return result
        self.run(collect,self.scanned,stage="Reading Netsh observations (may be cached)")
    def scanned(self,result):
        if self.linux and result.access_points and result.access_points[0].interface_id != self.interface.get().split(" | ", 1)[0]:
            self.status.set("Adapter changed. Scan again.")
            return
        self.adapter_status.set("Managed Ready — scan completed; Monitor RX not verified")
        self.app.scan_result=result
        if self.linux:
            self.app.linux_adapters = result.interfaces
            ident = result.access_points[0].interface_id if result.access_points else self.interface.get().split(" | ", 1)[0]
            self.app.selected_adapter = next((a for a in result.interfaces if a["id"] == ident), None)
        else:
            self.interfaces.configure(values=["All interfaces"]+[i["id"]+" | "+i["description"] for i in result.interfaces])
        self.refresh();self.status.set(f"{len(result.access_points)} BSSIDs from {result.source_tool}. Freshness: {result.freshness}. "+" ".join(result.warnings))
    def refresh(self):
        self.table.delete(*self.table.get_children());self.rows={}
        if not self.app.scan_result:
            self.status.set("No scan results yet. Scan to discover nearby access points; no connection or password is required.");return
        for i,ap in enumerate(self.app.scan_result.access_points):
            if self.query.get().casefold() not in (ap.ssid+ap.bssid).casefold():continue
            m=ap.metadata;key=str(i);self.rows[key]=ap
            signal=(str(m["signal_percent"])+" %") if m.get("signal_percent") is not None else (str(m["rssi_dbm"])+" dBm") if m.get("rssi_dbm") is not None else "Unknown"
            self.table.insert("","end",iid=key,values=(ap.ssid or "Hidden SSID",ap.bssid,ap.security.get("protocol","Unknown"),
                ap.security.get("cipher_summary") or ", ".join(ap.security.get("pairwise_ciphers",[])) or "Unknown",signal,m.get("band","Unknown"),m.get("channel","Unknown"),standard(ap),m.get("frequency_mhz") or "Unknown",m.get("authentication_summary") or "Unknown",local_time(ap.observed_at),ap.source_tool))
    def selected(self):
        ids=self.table.selection();return self.rows.get(ids[0]) if ids else None
    def details(self):
        ap=self.selected()
        if ap:detail_dialog(self,"Network Details",network_details(ap,self.app.scan_result.freshness),raw=asdict(ap))
    def choose(self):
        ap=self.selected()
        if ap and self.editable():
            if self.linux:
                self.app.selected_adapter = next((a for a in self.app.linux_adapters if a["id"] == ap.interface_id), None)
                self.app.selected_ap = ap
                self.app.show_page("Import & Capture")
                return
            self.app.selected_ap=ap;self.change_snapshot(snapshot_for(ap));self.app.show_page("Security Assessment")

    def start_assessment(self):
        if not self.editable():
            return
        ap = self.selected()
        adapter = self.app.selected_adapter
        if not ap or not adapter or adapter["bus"] != "USB" or ap.interface_id != adapter["id"]:
            self.status.set("Select a permitted AP from a USB scan.")
            return
        selection = assessment_dialog(self, ap, adapter, self.duration.get())
        if selection is None:
            return
        duration, connected = selection
        self.duration.set(str(duration))
        self.app.selected_ap = ap
        self.app.capture_status = "PREPARING"

        def complete(result):
            self.app.latest_assessment = result
            self.app.capture_status = "CAPTURED"
            self.status.set("AI Input Ready")
            self.adapter_status.set("RX Unavailable — Connected-only Partial saved" if result["full"].get("assessment_mode")=="connected_only" else "Adapter Restored — Assessment saved; next Monitor RX not guaranteed")
            if not self.app.closing:
                self.app.show_page("Assessment Results")

        def failed(exc):
            self.app.capture_status = "CANCELLED" if isinstance(exc, InterruptedError) else "ERROR"
            detail = getattr(exc, "assessment_detail", str(exc))
            outcome=getattr(exc,'usb_reception',{}).get('outcome')
            self.adapter_status.set("Operation cancelled; next Assessment verifies RX" if isinstance(exc,InterruptedError) else
                                    "RX active; target Beacon not verified" if outcome=='target_not_observed' else
                                    "RX counter unavailable; reception not verified" if outcome=='rx_counter_unavailable' else
                                    "RX Unavailable" if outcome=='rx_silent' else "Adapter state needs checking")
            if outcome in ("rx_silent","rx_counter_unavailable"):
                detail += "\nAutomatic recovery was unsuccessful. Retry collection or reconnect the USB if needed."
            self.status.set(detail)
            if not self.app.closing and not isinstance(exc, InterruptedError):
                messagebox.showerror("Assessment stopped", detail, parent=self)

        self._partial_retries=0
        arguments = {} if connected is None else {"connected_request": connected,"decide_partial":lambda reason:self.worker.ask(self.choose_partial)}
        if not self.run(lambda: assess(adapter, ap, self.worker.cancel, self.worker.report, duration, **arguments),
                        complete, error=failed, stage="Preparing Capture") and connected is not None:
            connected.take_secret()
