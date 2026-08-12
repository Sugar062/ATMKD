from core.device_classifier import classify_device
from core.vendor_lookup import lookup_vendor


def test_classify_by_hostname_smartphone():
    assert classify_device(hostname="Johns-iPhone", vendor="Apple") == "Smartphone"


def test_classify_by_hostname_router():
    assert classify_device(hostname="TP-Link-Router", vendor="TP-Link") == "Router"


def test_classify_by_vendor_iot_fallback():
    assert classify_device(hostname="unknown-device", vendor="Philips (Hue)") == "IoT"


def test_classify_unknown_when_no_hints():
    assert classify_device(hostname=None, vendor=None) == "Unknown"


def test_vendor_lookup_known_prefix():
    assert lookup_vendor("B8:27:EB:11:22:33") == "Raspberry Pi Foundation"


def test_vendor_lookup_unknown_prefix():
    assert lookup_vendor("00:00:00:11:22:33") == "Unknown"


def test_vendor_lookup_invalid_mac():
    assert lookup_vendor("not-a-mac") == "Unknown"
