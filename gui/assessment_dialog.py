"""User authorization and transient credentials for the two assessment modes."""
import tkinter as tk
from tkinter import ttk

from collector.connected import ConnectedRequest
from collector.connected_nm import CHECK_TYPES, endpoint


def assessment_dialog(parent, ap, adapter, duration):
    window = tk.Toplevel(parent)
    window.title("Start Assessment")
    window.transient(parent.winfo_toplevel())
    window.resizable(False, False)
    frame = ttk.Frame(window, padding=16)
    frame.grid(sticky="nsew")
    frame.columnconfigure(1, weight=1)
    label = ap.security.get("protocol", "Unknown")
    network_hint = ap.metadata.get("connected_security_hint")
    is_open = network_hint == "open" or label.casefold() in {"--", "open"}
    for row, (title, value) in enumerate((
        ("Network Name", ap.ssid or "Hidden SSID"), ("Selected BSSID", ap.bssid), ("Security", "Open" if is_open else label),
        ("Selected USB Adapter", f'{adapter["id"]} · {adapter["description"]}'),
    )):
        ttk.Label(frame, text=title).grid(row=row, column=0, sticky="w", padx=(0, 16), pady=2)
        ttk.Label(frame, text=value).grid(row=row, column=1, sticky="w")

    mode = tk.StringVar(frame, "Passive Assessment")
    ttk.Label(frame, text="Assessment Mode").grid(row=4, column=0, sticky="w", pady=(12, 2))
    picker = ttk.Combobox(frame, state="readonly", textvariable=mode,
                          values=("Passive Assessment", "Connected Assessment"), width=24)
    picker.grid(row=4, column=1, sticky="w", pady=(12, 2))
    ttk.Label(frame, text="Password").grid(row=5, column=0, sticky="w")
    secret_row = ttk.Frame(frame)
    secret_row.grid(row=5, column=1, sticky="w", pady=4)
    entry = ttk.Entry(secret_row, show="*", exportselection=False)
    entry.pack(side="left")
    show = tk.BooleanVar(frame)
    visibility = ttk.Checkbutton(secret_row, text="Show Password", variable=show,
                                 command=lambda: entry.configure(show="" if show.get() else "*"))
    visibility.pack(side="left", padx=6)
    ttk.Label(frame, text="Capture Duration (s)").grid(row=6, column=0, sticky="w", pady=4)
    seconds = tk.StringVar(frame, duration)
    ttk.Spinbox(frame, from_=1, to=300, textvariable=seconds, width=7).grid(row=6, column=1, sticky="w")
    unsupported = not ap.ssid or network_hint == "unsupported"
    notice = tk.StringVar(frame)
    ttk.Label(frame, textvariable=notice, wraplength=520).grid(row=7, column=0, columnspan=2, sticky="w", pady=4)

    extras = tk.BooleanVar(frame)
    toggle = ttk.Checkbutton(frame, text="Specify authorized TCP test endpoints", variable=extras)
    toggle.grid(row=8, column=0, columnspan=2, sticky="w", pady=4)
    table = ttk.Frame(frame)
    table.grid(row=9, column=0, columnspan=2, sticky="ew")
    for col, heading in enumerate(("Check", "IP address", "TCP port", "Expected access")):
        ttk.Label(table, text=heading).grid(row=0, column=col, sticky="w")
    rows = []
    for row, kind in enumerate(CHECK_TYPES, 1):
        ttk.Label(table, text=kind.replace("_", " ").title()).grid(row=row, column=0, sticky="w", padx=(0, 10))
        address, port = ttk.Entry(table, width=22), ttk.Entry(table, width=8)
        expected = ttk.Combobox(table, values=("unknown", "allowed", "blocked"), state="readonly", width=10)
        expected.set("unknown")
        for col, widget in enumerate((address, port, expected), 1):
            widget.grid(row=row, column=col, sticky="w", pady=2, padx=(0, 5))
        rows.append((kind, address, port, expected))
    consent = tk.BooleanVar(frame)
    ttk.Checkbutton(frame, variable=consent, text="I am authorized to assess this AP and any specified endpoints.").grid(
        row=10, column=0, columnspan=2, sticky="w", pady=(10, 4))
    confirm = ttk.Frame(frame)
    confirm.grid(row=12, column=0, columnspan=2, sticky="e")
    error = tk.StringVar(frame)
    ttk.Label(frame, textvariable=error, wraplength=520).grid(row=11, column=0, columnspan=2, sticky="w")
    result = None

    def refresh(*_):
        connected = mode.get() == "Connected Assessment"
        if not connected:
            extras.set(False)
        if not connected or is_open or unsupported:
            entry.state(["!disabled"])
            entry.delete(0, tk.END)
            entry.state(["disabled"])
            show.set(False)
            entry.configure(show="*")
            visibility.state(["disabled"])
        else:
            entry.state(["!disabled"])
            visibility.state(["!disabled"])
        toggle.state(["!disabled"] if connected and not unsupported else ["disabled"])
        if connected and extras.get() and not unsupported:
            table.grid()
        else:
            table.grid_remove()
        notice.set(
            "Use a disconnected USB adapter. Keep Internet on the internal adapter." if not connected else
            "Connected mode supports visible Open and WPA/WPA2/WPA3 Personal networks only." if unsupported else
            "Only named on-link test endpoints are checked. Leave fields blank to skip checks."
        )
        error.set("")

    def close():
        entry.state(["!disabled"])
        entry.delete(0, tk.END)
        window.destroy()

    def submit():
        nonlocal result
        if not consent.get():
            error.set("Confirm that you are authorized to assess the selected scope.")
            return
        try:
            value = int(seconds.get())
            if not 1 <= value <= 300:
                raise ValueError
        except ValueError:
            error.set("Enter a capture duration between 1 and 300 seconds.")
            return
        request = None
        if mode.get() == "Connected Assessment":
            if unsupported:
                error.set("This network's authentication method or hidden SSID is unsupported in Connected mode.")
                return
            if not is_open and not entry.get():
                error.set("Enter the Wi-Fi password for the selected AP.")
                return
            checks = []
            if extras.get():
                try:
                    for kind, address, port, expected in rows:
                        if not address.get().strip() and not port.get().strip():
                            continue
                        number = int(port.get())
                        checks.append({"kind": kind, "address": str(endpoint(address.get().strip(), number)),
                                       "port": number, "expected": expected.get()})
                except ValueError:
                    error.set("Enter a valid unicast IP address and TCP port for each selected endpoint.")
                    return
            request = ConnectedRequest("" if is_open else entry.get(), tuple(checks))
        result = value, request
        close()

    ttk.Button(confirm, text="Cancel", command=close).pack(side="left", padx=4)
    ttk.Button(confirm, text="Start", command=submit, style="Accent.TButton").pack(side="left")
    window.protocol("WM_DELETE_WINDOW", close)
    window.bind("<Escape>", lambda event: close())
    picker.bind("<<ComboboxSelected>>", refresh)
    toggle.configure(command=refresh)
    refresh()
    window.wait_visibility()
    window.grab_set()
    picker.focus_set()
    parent.wait_window(window)
    return result
