"""Actual database counts and recent assessments, with empty states and no fake chart."""
from tkinter import ttk
import platform
from ai_core.analyzer import is_configured
from collector.reader import tool
from secure_wave.application.presentation import local_time
from gui.components import Page, tree


class DashboardPage(Page):
    def __init__(self,parent,app):
        super().__init__(parent,app,"Secure Wave Analyzer — AI Edition V2")
        self.button("Scan Wi-Fi",lambda:app.show_page("Wi-Fi Scanner"))
        self.button("Analyze Network",lambda:app.show_page("Security Assessment"))
        self.button("View History",lambda:app.show_page("Assessment History"))
        cards=ttk.Frame(self);cards.pack(fill="x",padx=12,pady=12);self.cards={}
        labels=["Networks Discovered","Total Assessments","Detected Risk Groups","Need More Information"]
        for i,label in enumerate(labels):
            box=ttk.LabelFrame(cards,text=label,padding=14);box.grid(row=0,column=i,sticky="nsew",padx=4)
            value=ttk.Label(box,text="0",font=("Segoe UI",24,"bold"));value.pack(anchor="w");self.cards[label]=value;cards.columnconfigure(i,weight=1)
        self.latest=ttk.Label(self,text="",wraplength=950,style="Section.TLabel");self.latest.pack(anchor="w",padx=16,pady=8)
        self.ai=ttk.Label(self,text="",style="Hint.TLabel",wraplength=950);self.ai.pack(anchor="w",padx=16,pady=6)
        self.capture=ttk.Label(self,text="",style="Hint.TLabel",wraplength=950);self.capture.pack(anchor="w",padx=16,pady=3)
        ttk.Label(self,text="Recent Assessments",style="Section.TLabel").pack(anchor="w",padx=16,pady=(14,5))
        self.recent=tree(self,["Date and Time","Network","Mode","Overall Result","AI Analysis"],[180,200,100,280,160])
        ttk.Label(self,text="Low / Medium / High indicate detected requirement issues. No Risk Findings Detected and Insufficient Evidence are different outcomes. No result certifies absolute safety.",style="Hint.TLabel",wraplength=960).pack(anchor="w",padx=16,pady=12)
        self.refresh()
    def refresh(self):
        repo=self.app.service.repository;stats=repo.dashboard_stats();scans=repo.scans(limit=1);records=repo.assessments(limit=8)
        values=[len(scans[0]["access_points"]) if scans else 0,stats["total"],stats["issue_groups"],stats["needs_information"]]
        for label,value in zip(self.cards,values):self.cards[label].configure(text=str(value))
        self.latest.configure(text="Latest Assessment: "+(records[0]["overall_result"]+" — "+local_time(records[0]["created_at"]) if records else "No assessments yet"))
        self.ai.configure(text="AI Analyzer: Configured" if is_configured() else "AI Model Not Configured")
        try:
            tool("tshark")
            tshark_status="TShark available"
        except RuntimeError:
            tshark_status="TShark unavailable — capture import disabled"
        adapters = getattr(self.app, "linux_adapters", [])
        adapter_status="Windows Native Wi-Fi API / Netsh scanner" if platform.system()=="Windows" else f"{len(adapters)} adapters detected; refresh in Wi-Fi Scanner"
        page = self.app._pages.get("Capture Evidence")
        capture_status = "CAPTURING / PREPARING" if page and page.live.active else getattr(self.app, "capture_status", "IDLE")
        self.capture.configure(text=f"OS: {platform.system()} · {adapter_status} · {tshark_status} · Capture: {capture_status}")
        self.recent.delete(*self.recent.get_children())
        for r in records:self.recent.insert("","end",values=(local_time(r["created_at"]),r["ssid"] or "Hidden / manual",r["mode"].title(),r["overall_result"],r["ai_status"]))
        self.status.set("Actual saved records only. Scan nearby Wi-Fi or create a manual target to begin." if not records else "History includes both observed and reported configuration assessments; review completeness and evidence sources.")
