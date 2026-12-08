"""Nearby network list and grouped metadata, with raw data explicitly optional."""
from dataclasses import asdict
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
        self.button("Scan Networks",self.scan);self.button("Netsh Fallback",self.netsh)
        self.button("Network Details",self.details);self.button("Analyze Selected",self.choose)
        self.interface=tk.StringVar(value="All interfaces")
        row=ttk.Frame(self);row.pack(fill="x",padx=12,pady=6)
        ttk.Label(row,text="Wi-Fi adapter:").pack(side="left")
        self.interfaces=ttk.Combobox(row,textvariable=self.interface,values=["All interfaces"],state="readonly",width=62);self.interfaces.pack(side="left",padx=8)
        Tooltip(self.interfaces,"All interfaces enables Native Wi-Fi with Netsh fallback. A specific adapter uses its Native interface ID.")
        self.query=tk.StringVar();ttk.Label(row,text="Search:").pack(side="left",padx=(12,4));ttk.Entry(row,textvariable=self.query,width=24).pack(side="left",fill="x",expand=True)
        self.query.trace_add("write",lambda *_:self.refresh())
        self.table=tree(self,["Network Name","BSSID","Security","Encryption","Signal Strength","Band","Channel","Wi-Fi Standard"],[170,150,165,110,115,90,70,140])
        self.table.bind("<Double-1>",lambda e:self.details())
        ttk.Button(self,text="Cancel Scan",command=self.worker.cancel.set).pack(anchor="w",padx=12,pady=5)
        self.refresh()
    def scan(self):
        chosen=self.interface.get();ident=None if chosen=="All interfaces" else chosen.split(" | ",1)[0]
        self.run(lambda:self.app.service.scan(ident,self.worker.cancel),self.scanned,stage="Scanning nearby Wi-Fi")
    def netsh(self):
        def collect():
            result=scan_netsh();self.app.service.repository.save_scan(asdict(result));return result
        self.run(collect,self.scanned,stage="Reading Netsh observations (may be cached)")
    def scanned(self,result):
        self.app.scan_result=result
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
                ap.security.get("cipher_summary") or ", ".join(ap.security.get("pairwise_ciphers",[])) or "Unknown",signal,m.get("band","Unknown"),m.get("channel","Unknown"),standard(ap)))
    def selected(self):
        ids=self.table.selection();return self.rows.get(ids[0]) if ids else None
    def details(self):
        ap=self.selected()
        if ap:detail_dialog(self,"Network Details",network_details(ap,self.app.scan_result.freshness),raw=asdict(ap))
    def choose(self):
        ap=self.selected()
        if ap and self.editable():
            self.app.selected_ap=ap;self.change_snapshot(snapshot_for(ap));self.app.show_page("Security Assessment")
