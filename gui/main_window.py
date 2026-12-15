"""Main application window: sidebar navigation + page switching."""

from __future__ import annotations

import platform
import tkinter as tk
from tkinter import ttk

from config.settings import palette, settings
from application.wifi_evidence.library import AssessmentLibrary
from application.wifi_evidence.storage import AssessmentStorage
from gui.pages.dashboard import DashboardPage
from gui.pages.results import ResultsPage
from gui.pages.scanner import WifiNetworksPage
from gui.pages.assessment import AssessmentPage
from gui.pages.history import HistoryPage
from gui.pages.settings import SettingsPage
from gui.pages.devices import DevicesPage
from gui.pages.capture_evidence import CaptureEvidencePage
from secure_wave.application.service import AnalyzerService
from database.edition_repository import EditionRepository
from utils.logger import get_logger

logger = get_logger(__name__)

NAV_ITEMS = [
    "Dashboard",
    "Wi-Fi Scanner",
    "Import & Capture",
    "Assessment Results",
    "Assessment History",
    "Settings",
]

PAGE_CLASSES = {
    "Dashboard": DashboardPage,
    "Wi-Fi Scanner": WifiNetworksPage,
    "Assessment Results": ResultsPage,
    "Import & Capture": CaptureEvidencePage,
    "Security Assessment": AssessmentPage,
    "Local Devices": DevicesPage,
    "Assessment History": HistoryPage,
    "Settings": SettingsPage,
}


class MainWindow(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{settings.app_name} — {settings.app_subtitle}")
        self.geometry("1200x760")
        self.minsize(1000, 640)
        self.configure(bg=palette.background)
        style=ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame",background="#F4F7FB")
        style.configure("TLabel",background="#F4F7FB",foreground="#243247",font=("Segoe UI",10))
        style.configure("Title.TLabel",font=("Segoe UI",19,"bold"),foreground="#182E49")
        style.configure("Section.TLabel",font=("Segoe UI",12,"bold"),foreground="#243247")
        style.configure("Hint.TLabel",font=("Segoe UI",9),foreground="#596B81",background="#F4F7FB")
        style.configure("TButton",padding=(10,7),font=("Segoe UI",10),background="#E6EDF5",foreground="#203C5D",borderwidth=0)
        style.map("TButton",background=[("active","#D7E5F5")])
        style.configure("Accent.TButton",background="#235E9E",foreground="#FFFFFF")
        style.map("Accent.TButton",background=[("disabled","#AAB9CB"),("active","#194C84")],foreground=[("disabled","#F4F7FB"),("active","#FFFFFF")])
        style.configure("TCheckbutton",background="#F4F7FB",font=("Segoe UI",10))
        style.configure("TLabelframe",background="#F4F7FB")
        style.configure("TLabelframe.Label",background="#F4F7FB",font=("Segoe UI",10))
        style.configure("Treeview",rowheight=30,font=("Segoe UI",10),background="#FFFFFF",fieldbackground="#FFFFFF",foreground="#243247")
        style.configure("Treeview.Heading",font=("Segoe UI",10,"bold"),padding=7)
        style.configure("TNotebook.Tab",padding=(16,8),font=("Segoe UI",10))
        self.service = AnalyzerService(EditionRepository(settings.db_path))
        self.scan_result = self.snapshot = self.result = self.ai_analysis = self.selected_ap = None
        self.job_owner = None
        self.linux_adapters = []
        self.selected_adapter = None
        self.capture_status = "IDLE"
        self.closing = False

        self._pages: dict[str, tk.Frame] = {}
        self._nav_buttons: dict[str, tk.Button] = {}
        self._current_page: str | None = None

        self.assessment_storage = AssessmentStorage()
        self.assessment_library = AssessmentLibrary(self.assessment_storage)
        self.latest_assessment = None
        self._build_layout()
        if platform.system() == "Linux":
            self.show_page("Wi-Fi Scanner")
            scanner = self._pages["Wi-Fi Scanner"]
            self.after_idle(lambda: scanner.load_adapters() if scanner.winfo_exists() else None)
        else:
            self.show_page("Dashboard")
        self.protocol("WM_DELETE_WINDOW", self._close)

    def _close(self):
        if self.closing:
            return
        if self.job_owner:
            from tkinter import messagebox
            if not messagebox.askyesno("Operation in progress", "Close the application? The current operation may not finish. An AI request already sent may still be billed.", parent=self):
                return
            self.job_owner.worker.cancel.set()
            self.closing = True
            self.title("Secure Wave Analyzer — cancelling and restoring adapter...")
            self._wait_for_close()
        else:
            self.destroy()

    def _wait_for_close(self):
        if self.job_owner:
            self.after(100, self._wait_for_close)
        else:
            self.destroy()

    # -- layout ------------------------------------------------------------------
    def _build_layout(self) -> None:
        sidebar = tk.Frame(self, bg=palette.surface, width=220)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        title_frame = tk.Frame(sidebar, bg=palette.surface, pady=20)
        title_frame.pack(fill="x")
        tk.Label(
            title_frame, text="🛡  Secure Wave", bg=palette.surface, fg=palette.text,
            font=("Segoe UI", 14, "bold"),
        ).pack()
        tk.Label(
            title_frame, text="Analyzer", bg=palette.surface, fg=palette.accent,
            font=("Segoe UI", 12, "bold"),
        ).pack()

        nav_frame = tk.Frame(sidebar, bg=palette.surface)
        nav_frame.pack(fill="both", expand=True, pady=10)

        for item in NAV_ITEMS:
            button = tk.Button(
                nav_frame,
                text=item,
                anchor="w",
                relief="flat",
                bg=palette.surface,
                fg=palette.text,
                activebackground=palette.surface_alt,
                activeforeground=palette.accent,
                padx=20,
                pady=10,
                font=("Segoe UI", 10),
                command=lambda name=item: self.show_page(name),
            )
            button.pack(fill="x")
            self._nav_buttons[item] = button

        self.content_area = tk.Frame(self, bg=palette.background)
        self.content_area.pack(side="right", fill="both", expand=True)

    # -- navigation ------------------------------------------------------------
    def show_page(self, name: str) -> None:
        name={"WiFi Networks":"Wi-Fi Scanner","History":"Assessment History","Reports":"Assessment History","Data Import":"Import & Capture","Capture Evidence":"Import & Capture"}.get(name,name)
        if name not in PAGE_CLASSES:
            logger.warning("Unknown page requested: %s", name)
            return

        if self._current_page:
            if previous := self._nav_buttons.get(self._current_page):
                previous.config(bg=palette.surface, fg=palette.text)
            self._pages[self._current_page].pack_forget()

        if name not in self._pages:
            page_cls = PAGE_CLASSES[name]
            self._pages[name] = page_cls(self.content_area, self)
        else:
            refresher = getattr(self._pages[name], "refresh", None) or getattr(
                self._pages[name], "refresh_from_db", None
            )
            if refresher:
                try:
                    refresher()
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Refresh failed for page %s: %s", name, exc)

        self._pages[name].pack(fill="both", expand=True)
        if active := self._nav_buttons.get(name):
            active.config(bg=palette.surface_alt, fg=palette.accent)
        self._current_page = name
