"""
Network Details dialog (Sections 2, 8 & 14 of the per-network device spec).

Consolidates: Network Information, Security Analysis, Connected Devices,
Risk Assessment, and Recommendations for ONE WiFi network — there is no
separate "Connected Devices Scanner" page; this dialog IS how connected
devices are surfaced, always scoped to the network the user selected.
"""

from __future__ import annotations

import tkinter as tk

from config.settings import palette
from core.security_analyzer import analyze_network
from database.models import NetworkRecord
from gui.widgets.device_table import DeviceTable
from gui.widgets.risk_badge import RiskBadge


class NetworkDetailsDialog(tk.Toplevel):
    def __init__(self, parent, network: NetworkRecord):
        super().__init__(parent, bg=palette.background)
        self.title(f"Network Details — {network.ssid}")
        self.geometry("640x680")
        self.configure(bg=palette.background)
        self._network = network
        self._assessment = None

        canvas = tk.Canvas(self, bg=palette.background, highlightthickness=0)
        scrollbar = tk.Scrollbar(self, orient="vertical", command=canvas.yview)
        body = tk.Frame(canvas, bg=palette.background)
        body.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=body, anchor="nw", width=610)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True, padx=(16, 0), pady=16)
        scrollbar.pack(side="right", fill="y")

        self._build_network_information(body, network)
        self._build_security_analysis(body, network)
        self._build_connected_devices(body, network)
        self._build_recommendations(body, network)

        tk.Button(self, text="Close", command=self.destroy).pack(side="bottom", pady=8)

    # -- Network Information ---------------------------------------------------
    def _section_header(self, parent, text: str) -> None:
        tk.Label(
            parent, text=text, bg=palette.background, fg=palette.accent,
            font=("Segoe UI", 12, "bold"), anchor="w",
        ).pack(fill="x", pady=(16, 6))

    def _field_row(self, parent, label: str, value: str) -> None:
        row = tk.Frame(parent, bg=palette.surface)
        row.pack(fill="x", pady=1)
        tk.Label(
            row, text=label, bg=palette.surface, fg=palette.text_muted, width=18, anchor="w",
            font=("Segoe UI", 9, "bold"), padx=8, pady=4,
        ).pack(side="left")
        tk.Label(
            row, text=value, bg=palette.surface, fg=palette.text, anchor="w", padx=4,
        ).pack(side="left", fill="x")

    def _build_network_information(self, parent, network: NetworkRecord) -> None:
        self._section_header(parent, "Network Information")
        card = tk.Frame(parent, bg=palette.surface)
        card.pack(fill="x")
        for label, value in [
            ("SSID", network.ssid),
            ("BSSID", network.bssid),
            (
                "Signal Strength",
                f"{network.signal_strength} dBm" if network.signal_strength is not None else "N/A",
            ),
            ("Channel", str(network.channel) if network.channel is not None else "N/A"),
            ("Frequency", f"{network.frequency} GHz" if network.frequency else "N/A"),
        ]:
            self._field_row(card, label, value)

    # -- Security Analysis ---------------------------------------------------
    def _build_security_analysis(self, parent, network: NetworkRecord) -> None:
        self._section_header(parent, "Security Analysis")

        unknown_count = 0
        if network.device_info_available:
            unknown_count = sum(1 for d in network.devices if d.vendor == "Unknown")

        assessment = analyze_network(
            ssid=network.ssid,
            bssid=network.bssid,
            authentication=network.authentication,
            encryption=network.encryption,
            unknown_device_count=unknown_count,
        )
        self._assessment = assessment

        card = tk.Frame(parent, bg=palette.surface, padx=8, pady=8)
        card.pack(fill="x")

        title_row = tk.Frame(card, bg=palette.surface)
        title_row.pack(fill="x")
        tk.Label(
            title_row, text=f"{assessment.risk.score} / 100", bg=palette.surface,
            fg=palette.text, font=("Segoe UI", 18, "bold"),
        ).pack(side="left")
        RiskBadge(title_row, assessment.risk.level).pack(side="right")

        self._field_row(card, "Authentication", assessment.authentication)
        self._field_row(card, "Encryption", assessment.encryption)

        tk.Label(
            card, text="Vulnerabilities", bg=palette.surface, fg=palette.text_muted,
            font=("Segoe UI", 9, "bold"), anchor="w",
        ).pack(fill="x", pady=(8, 2))
        for vuln in assessment.vulnerabilities:
            tk.Label(
                card, text=f"• {vuln}", bg=palette.surface, fg=palette.text, anchor="w",
                justify="left", wraplength=560,
            ).pack(fill="x")

        tk.Label(
            card, text="Risk Reasons", bg=palette.surface, fg=palette.text_muted,
            font=("Segoe UI", 9, "bold"), anchor="w",
        ).pack(fill="x", pady=(8, 2))
        for reason in assessment.risk.reasons:
            tk.Label(
                card, text=f"• {reason}", bg=palette.surface, fg=palette.text, anchor="w",
                justify="left", wraplength=560,
            ).pack(fill="x")

    # -- Connected Devices ---------------------------------------------------
    def _build_connected_devices(self, parent, network: NetworkRecord) -> None:
        self._section_header(parent, "Connected Devices")
        card = tk.Frame(parent, bg=palette.surface, padx=8, pady=8)
        card.pack(fill="x")

        if not network.device_info_available:
            tk.Label(
                card,
                text=(
                    "Device information unavailable — not detectable with the current scan "
                    "method. Nearby WiFi scanning only reveals access point information; "
                    "connected-device details are only determinable for the network this "
                    "host is currently, authorizedly connected to."
                ),
                bg=palette.surface, fg=palette.text_muted, anchor="w", justify="left",
                wraplength=560,
            ).pack(fill="x")
            return

        total = (
            network.connected_devices
            if network.connected_devices is not None
            else len(network.devices)
        )
        tk.Label(
            card, text=f"Total Devices: {total}", bg=palette.surface, fg=palette.text,
            font=("Segoe UI", 10, "bold"), anchor="w",
        ).pack(fill="x", pady=(0, 6))

        if not network.devices:
            tk.Label(
                card, text="No devices detected.", bg=palette.surface, fg=palette.text_muted,
                anchor="w",
            ).pack(fill="x")
            return

        table = DeviceTable(card)
        table.pack(fill="x")
        table.load(network.devices)

    # -- Recommendations ---------------------------------------------------
    def _build_recommendations(self, parent, network: NetworkRecord) -> None:
        self._section_header(parent, "Recommendations")
        card = tk.Frame(parent, bg=palette.surface, padx=8, pady=8)
        card.pack(fill="x")
        recommendations = self._assessment.recommendations if self._assessment else []
        for rec in recommendations:
            tk.Label(
                card, text=f"• {rec}", bg=palette.surface, fg=palette.text, anchor="w",
                justify="left", wraplength=560,
            ).pack(fill="x")
