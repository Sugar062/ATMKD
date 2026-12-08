"""Explicitly authorized local inventory, retained from the working AI Edition."""
import copy
import json
import tkinter as tk
from tkinter import ttk, messagebox
from secure_wave.collectors.local_devices import connected_context, discover_devices
from gui.components import Page, tree, detail_dialog, text_dialog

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
            self.status.set("Connected BSSID: " + scope["bssid"] + " | Interface: " + scope["interface"] + " | Authorized scope to confirm: " + scope["subnet"])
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
        detail_dialog(self, "Inventory differences - not attack detection", [("Observation changes", [("Previous time", before["created_at"]), ("Current time", after["created_at"]), ("Newly observed", ", ".join(sorted(b-a)) or "None"), ("Not observed again", ", ".join(sorted(a-b)) or "None"), ("Limitation", "Visibility changes do not establish an attack.")])])
