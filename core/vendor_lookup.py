"""
Best-effort MAC OUI -> vendor lookup.

Ships with a small built-in table covering common consumer/network vendors
so the app works fully offline. Never fabricates a vendor — unmatched
prefixes are reported as 'Unknown'.
"""

from __future__ import annotations

from utils.validators import is_valid_mac

# A small, illustrative OUI table (first 3 octets, upper-case, colon-joined).
# Not exhaustive — real deployments could extend this from a downloaded
# IEEE OUI database, kept out of scope here to avoid network dependencies.
_OUI_TABLE: dict[str, str] = {
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "AC:DE:48": "Apple",
    "3C:D9:2B": "Hewlett Packard",
    "00:1A:11": "Google",
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "00:1B:63": "Apple",
    "3C:15:C2": "Apple",
    "68:D9:3C": "TP-Link",
    "50:C7:BF": "TP-Link",
    "C4:E9:84": "TP-Link",
    "94:10:3E": "Belkin",
    "00:17:88": "Philips (Hue)",
    "18:B4:30": "Nest Labs",
    "64:16:66": "Amazon Technologies",
    "AC:63:BE": "Amazon Technologies",
    "FC:65:DE": "Amazon Technologies",
    "00:24:E4": "Withings",
    "B0:BE:76": "Samsung",
    "5C:0A:5B": "Samsung",
    "8C:79:F5": "Samsung",
    "00:11:32": "Synology",
    "00:E0:4C": "Realtek",
    "DC:A6:32:0": "Raspberry Pi",
}


def lookup_vendor(mac_address: str | None) -> str:
    """Return the best-effort vendor name for a MAC address, or 'Unknown'."""
    if mac_address is None or not is_valid_mac(mac_address):
        return "Unknown"
    prefix = mac_address.strip().upper().replace("-", ":")[:8]
    return _OUI_TABLE.get(prefix, "Unknown")
