"""
Treeview-based table for displaying devices associated with ONE WiFi
network (never a global device list — see database.models.DeviceRecord).
"""

from __future__ import annotations

from tkinter import ttk

from config.settings import palette
from database.models import DeviceRecord

COLUMNS = ("status", "hostname", "ip", "mac", "vendor", "type")
HEADINGS = {
    "status": "Status",
    "hostname": "Hostname",
    "ip": "IP Address",
    "mac": "MAC Address",
    "vendor": "Vendor",
    "type": "Device Type",
}


class DeviceTable(ttk.Treeview):
    def __init__(self, parent):
        style = ttk.Style()
        style.configure(
            "DarkDevices.Treeview",
            background=palette.surface,
            fieldbackground=palette.surface,
            foreground=palette.text,
            rowheight=24,
            borderwidth=0,
        )
        style.configure(
            "DarkDevices.Treeview.Heading",
            background=palette.surface_alt,
            foreground=palette.text,
            font=("Segoe UI", 9, "bold"),
        )

        super().__init__(
            parent, columns=COLUMNS, show="headings", style="DarkDevices.Treeview", height=8
        )
        for col in COLUMNS:
            self.heading(col, text=HEADINGS[col])
            self.column(col, width=110, anchor="w")
        self.column("hostname", width=140)

        self.tag_configure("Unknown", foreground=palette.text_muted)

    def load(self, devices: list[DeviceRecord]) -> None:
        self.delete(*self.get_children())
        for dev in devices:
            item_id = dev.mac_address or dev.ip_address or dev.hostname
            tags = ("Unknown",) if dev.vendor == "Unknown" else ()
            self.insert(
                "",
                "end",
                iid=item_id,
                values=(dev.status, dev.hostname, dev.ip_address, dev.mac_address, dev.vendor, dev.device_type),
                tags=tags,
            )
