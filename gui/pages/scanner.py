"""Nearby network list and grouped metadata, with raw data explicitly optional."""
from dataclasses import asdict
import platform
import tkinter as tk
from tkinter import ttk
from secure_wave.collectors.netsh_scanner import scan_netsh
from secure_wave.normalization.evidence import snapshot_for
from secure_wave.application.presentation import local_time, value_text
from gui.components import Page, tree, detail_dialog, Tooltip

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
        self.button("Scan Networks",self.scan)
        self.button("Refresh Adapters" if self.linux else "Netsh Fallback",self.load_adapters if self.linux else self.netsh)
        self.button("Network Details",self.details);self.button("Select Target for Capture" if self.linux else "Analyze Selected",self.choose)
        self.interface=tk.StringVar(value="Select adapter" if self.linux else "All interfaces")
        row=ttk.Frame(self);row.pack(fill="x",padx=12,pady=6)
        ttk.Label(row,text="Wi-Fi adapter:").pack(side="left")
        self.interfaces=ttk.Combobox(row,textvariable=self.interface,values=["All interfaces"],state="readonly",width=62);self.interfaces.pack(side="left",padx=8)
        Tooltip(self.interfaces,"Linux: refresh adapters, inspect USB identity and select explicitly. Capture never selects an internal card." if self.linux else "All interfaces enables Native Wi-Fi with Netsh fallback. A specific adapter uses its Native interface ID.")
        self.query=tk.StringVar();ttk.Label(row,text="Search:").pack(side="left",padx=(12,4));ttk.Entry(row,textvariable=self.query,width=24).pack(side="left",fill="x",expand=True)
        self.query.trace_add("write",lambda *_:self.refresh())
        self.table=tree(self,["Network Name","BSSID","Security","Encryption","Signal Strength","Band","Channel","Wi-Fi Standard","Frequency MHz","Authentication / Flags","Last Seen","Data Source"],[170,150,165,110,115,90,70,140,110,220,160,100])
        for column in self.table["columns"]:
            self.table.heading(column, command=lambda c=column: self.sort(c))
        self.table.bind("<Double-1>",lambda e:self.details())
        ttk.Button(self,text="Cancel Scan",command=self.worker.cancel.set).pack(anchor="w",padx=12,pady=5)
        if self.linux:
            self.button("Adapter Details", self.adapter_details)
        self.refresh()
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
            self.interface.set("Select adapter")
            self.app.selected_adapter = None
            self.status.set(f"{len(adapters)} Wi-Fi adapters. Select the permitted USB adapter explicitly; inspect Adapter Details." if adapters else "No Wi-Fi adapter found. Check USB connection and driver.")
        self.run(lambda: discover_adapters(self.worker.cancel), loaded, stage="Detecting Linux Wi-Fi adapters")
    def adapter_details(self):
        ident = self.interface.get().split(" | ", 1)[0]
        adapter = next((a for a in self.app.linux_adapters if a["id"] == ident), None)
        if adapter:
            detail_dialog(self, "Adapter Details", [("Local adapter (not exported)", [(k, str(v)) for k,v in adapter.items()])], raw=adapter)
    def scan(self):
        chosen=self.interface.get();ident=None if chosen=="All interfaces" else chosen.split(" | ",1)[0]
        self.run(lambda:self.app.service.scan(ident,self.worker.cancel),self.scanned,stage="Scanning nearby Wi-Fi")
    def netsh(self):
        def collect():
            result=scan_netsh();self.app.service.repository.save_scan(asdict(result));return result
        self.run(collect,self.scanned,stage="Reading Netsh observations (may be cached)")
    def scanned(self,result):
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
                self.app.show_page("Capture Evidence")
                return
            self.app.selected_ap=ap;self.change_snapshot(snapshot_for(ap));self.app.show_page("Security Assessment")
