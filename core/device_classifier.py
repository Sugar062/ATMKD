"""Best-effort classification of a connected device's type (Section 13)."""

from __future__ import annotations

_HOSTNAME_HINTS: dict[str, list[str]] = {
    "Smartphone": ["iphone", "android", "galaxy", "pixel", "oneplus", "mobile"],
    "Laptop": ["macbook", "laptop", "notebook", "thinkpad", "surface"],
    "PC": ["desktop", "pc-", "workstation"],
    "Router": ["router", "gateway", "ap-", "accesspoint", "modem"],
    "IoT": [
        "hue",
        "nest",
        "echo",
        "alexa",
        "chromecast",
        "roku",
        "smarttv",
        "camera",
        "cam-",
        "printer",
        "thermostat",
        "plug",
        "sensor",
    ],
}

_VENDOR_HINTS: dict[str, str] = {
    "apple": "Smartphone",  # refined further by hostname where possible
    "samsung": "Smartphone",
    "raspberry pi": "IoT",
    "philips": "IoT",
    "nest labs": "IoT",
    "amazon": "IoT",
    "tp-link": "Router",
    "synology": "PC",
}


def classify_device(*, hostname: str | None, vendor: str | None) -> str:
    """Guess a device type from hostname/vendor hints; 'Unknown' if no match."""
    hostname_l = (hostname or "").lower()
    vendor_l = (vendor or "").lower()

    for device_type, hints in _HOSTNAME_HINTS.items():
        if any(hint in hostname_l for hint in hints):
            return device_type

    for vendor_hint, device_type in _VENDOR_HINTS.items():
        if vendor_hint in vendor_l:
            return device_type

    return "Unknown"
