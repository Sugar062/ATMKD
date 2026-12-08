"""Synthetic parser fixtures: these are not recorded or live observations."""
import ctypes as C
import struct

import pytest

from secure_wave.collectors.information_elements import parse_elements, parse_rsn
from secure_wave.collectors.native_wifi import BSSEntry, parse_bss_buffer
from secure_wave.collectors.netsh_scanner import parse_netsh
from secure_wave.collectors.local_devices import validate_scope


def rsn(akms=(2,), caps=0, cipher=4):
    suite = lambda n: b"\x00\x0f\xac" + bytes([n])
    return struct.pack("<H", 1) + suite(cipher) + struct.pack("<H", 1) + suite(cipher) + struct.pack("<H", len(akms)) + b"".join(suite(a) for a in akms) + struct.pack("<H", caps)


@pytest.mark.parametrize("akms,protocol", [((2,), "WPA2-Personal"), ((8,), "WPA3-Personal"), ((2, 8), "WPA2/WPA3-Transition"), ((18,), "OWE"), ((255,), "UNKNOWN")])
def test_rsn_modes(akms, protocol):
    value = parse_rsn(rsn(akms, 0xc0))
    assert value["protocol"] == protocol
    assert value["pmf_capable"] is True and value["pmf_required"] is True


@pytest.mark.parametrize("cut", [*range(1, 18), 19])
def test_truncated_rsn(cut):
    with pytest.raises(ValueError):
        parse_rsn(rsn()[:cut])


def test_absent_bits_and_invalid_ie_not_false():
    value = parse_rsn(rsn()[:-2])
    assert "pmf_capable" not in value
    value, warning = parse_elements(b"\x30\xff\x01", privacy=False)
    assert warning and value["protocol"] == "UNKNOWN"


def test_native_buffer_bounds():
    assert C.sizeof(BSSEntry) == 360 and BSSEntry.ie_offset.offset == 352
    entry = BSSEntry()
    entry.ssid.length = 3
    entry.ssid.value[:3] = b"Lab"
    entry.mac[:] = bytes.fromhex("001122334455")
    ie = bytes([48, len(rsn())]) + rsn()
    entry.ie_offset, entry.ie_size = 360, len(ie)
    raw = struct.pack("<II", 368 + len(ie), 1) + bytes(entry) + ie
    assert parse_bss_buffer(raw, "iface")[0].security["protocol"] == "WPA2-Personal"
    entry.ie_offset = 99999
    raw = struct.pack("<II", 368 + len(ie), 1) + bytes(entry) + ie
    assert not parse_bss_buffer(raw, "iface")[0].security
    with pytest.raises(ValueError):
        parse_bss_buffer(raw[:30], "iface")


def test_netsh_multiple_hidden_unicode_and_unknown_locale():
    output = "SSID 1 : Lab-\u00e9-\u7f51\n Authentication : WPA2-Personal\n Encryption : CCMP\n BSSID 1 : 00:11:22:33:44:55\n Channel : 6\n BSSID 2 : 00:11:22:33:44:66\nSSID 2 : \n BSSID 1 : 00:11:22:33:44:77\n"
    result = parse_netsh(output)
    assert len(result.access_points) == 3
    assert result.access_points[1].ssid == "Lab-\u00e9-\u7f51"
    assert result.access_points[2].ssid == "" and result.access_points[2].security == {}
    assert "group_cipher" not in result.access_points[0].security


def test_scope_consent_and_identity():
    with pytest.raises(PermissionError):
        validate_scope("a", "a", "192.168.1.0/24", "192.168.1.5", False)
    with pytest.raises(ValueError):
        validate_scope("a", "b", "192.168.1.0/24", "192.168.1.5", True)
    with pytest.raises(ValueError):
        validate_scope("a", "a", "8.8.8.0/24", "8.8.8.8", True)


def test_netsh_multiple_interfaces_and_percent_not_rssi():
    raw="Interface name : Wi-Fi\nSSID 1 : Lab\n Authentication : WPA2-Personal\n Encryption : CCMP\n BSSID 1 : 00:11:22:33:44:55\n Signal : 67%\n Band : 5 GHz\n Radio type : 802.11ax\nInterface name : USB Wi-Fi\nSSID 1 : Other\n BSSID 1 : 00:11:22:33:44:66\n"
    result=parse_netsh(raw)
    assert len(result.access_points)==2
    assert result.access_points[0].interface_id=="Wi-Fi" and result.access_points[1].interface_id=="USB Wi-Fi"
    assert result.access_points[1].security=={}
    assert result.access_points[0].metadata["signal_percent"]==67
    assert "rssi_dbm" not in result.access_points[0].metadata
