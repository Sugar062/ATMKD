"""Windows Native Wi-Fi scanner, with asynchronous completion and owned buffers.

ctypes layout follows wlanapi.h. No monitor mode, association or elevation.
"""
from __future__ import annotations

import ctypes as C
import os
import threading
from datetime import datetime, timezone

from secure_wave.collectors.information_elements import parse_elements
from secure_wave.domain.models import AccessPoint, ScanResult

U32, I32, U16, U8, U64 = C.c_uint32, C.c_int32, C.c_uint16, C.c_ubyte, C.c_uint64
GUID = U8 * 16


class SSID(C.Structure):
    _fields_ = [("length", U32), ("value", U8 * 32)]


class Interface(C.Structure):
    _fields_ = [("guid", GUID), ("description", U16 * 256), ("state", U32)]


class RateSet(C.Structure):
    _fields_ = [("length", U32), ("rates", U16 * 126)]


class BSSEntry(C.Structure):
    _fields_ = [("ssid", SSID), ("phy_id", U32), ("mac", U8 * 6),
                ("bss_type", U32), ("phy_type", U32), ("rssi", I32),
                ("quality", U32), ("in_reg_domain", U8), ("beacon_period", U16),
                ("timestamp", U64), ("host_timestamp", U64), ("capabilities", U16),
                ("frequency_khz", U32), ("rates", RateSet), ("ie_offset", U32), ("ie_size", U32)]


class Notification(C.Structure):
    _fields_ = [("source", U32), ("code", U32), ("guid", GUID),
                ("size", U32), ("data", C.c_void_p)]


def channel_for_frequency(mhz: int) -> tuple[int | None, str | None]:
    if mhz == 2484:
        return 14, "2.4 GHz"
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5, "2.4 GHz"
    if 5000 <= mhz < 5925:
        return (mhz - 5000) // 5, "5 GHz"
    if 5955 <= mhz <= 7115:
        return (mhz - 5950) // 5, "6 GHz"
    return None, None


def parse_bss_buffer(raw: bytes, interface: str) -> list[AccessPoint]:
    """Parse only a copied WLAN_BSS_LIST; relative IE offsets are entry-based."""
    if C.sizeof(BSSEntry) != 360 or BSSEntry.ie_offset.offset != 352:
        raise RuntimeError("Unsupported WLAN_BSS_ENTRY ABI")
    if len(raw) < 8:
        raise ValueError("Truncated BSS header")
    total = int.from_bytes(raw[:4], "little")
    count = int.from_bytes(raw[4:8], "little")
    entries_end = 8 + count * C.sizeof(BSSEntry)
    if total != len(raw) or total > 16_000_000 or entries_end > total:
        raise ValueError("Invalid BSS list bounds")
    points = []
    for i in range(count):
        start = 8 + i * C.sizeof(BSSEntry)
        entry = BSSEntry.from_buffer_copy(raw, start)
        if entry.ssid.length > 32:
            continue
        warnings = []
        ie_start, ie_end = start + entry.ie_offset, start + entry.ie_offset + entry.ie_size
        if entry.ie_size and (ie_start < entries_end or ie_end > total):
            security, warnings = {}, ["Invalid BSS information-element offset"]
        elif entry.ie_size:
            security, warnings = parse_elements(raw[ie_start:ie_end], bool(entry.capabilities & 0x10))
        else:
            security = {}  # No IEs: never infer WEP or absence of PMF/WPS.
        mhz = entry.frequency_khz // 1000
        channel, band = channel_for_frequency(mhz)
        ssid_bytes = bytes(entry.ssid.value[:entry.ssid.length])
        collected_at = datetime.now(timezone.utc).isoformat()
        try:
            observed = datetime.fromtimestamp(entry.host_timestamp / 10_000_000 - 11644473600, timezone.utc).isoformat() if entry.host_timestamp else collected_at
        except (ValueError, OSError, OverflowError):
            observed = collected_at
            warnings.append("Invalid host observation timestamp; collection time used.")
        points.append(AccessPoint(
            ssid_bytes.decode("utf-8", errors="replace"), ":".join(f"{v:02X}" for v in entry.mac),
            interface, "Native Wi-Fi", observed_at=observed, security=security, warnings=warnings,
            metadata={"rssi_dbm": entry.rssi, "signal_percent": entry.quality,
                      "frequency_mhz": mhz, "channel": channel, "band": band,
                      "phy_type": entry.phy_type, "ssid_bytes_hex": ssid_bytes.hex(),
                      "host_timestamp_100ns": entry.host_timestamp, "collected_at": collected_at} ))
    return points


def _library():
    if os.name != "nt":
        raise OSError("Native Wi-Fi is available only on Windows.")
    dll = C.WinDLL("wlanapi.dll")
    signatures = {
        "WlanOpenHandle": [U32, C.c_void_p, C.POINTER(U32), C.POINTER(C.c_void_p)],
        "WlanEnumInterfaces": [C.c_void_p, C.c_void_p, C.POINTER(C.c_void_p)],
        "WlanScan": [C.c_void_p, C.POINTER(GUID), C.c_void_p, C.c_void_p, C.c_void_p],
        "WlanQueryInterface": [C.c_void_p, C.POINTER(GUID), U32, C.c_void_p, C.POINTER(U32), C.POINTER(C.c_void_p), C.POINTER(U32)],
        "WlanGetNetworkBssList": [C.c_void_p, C.POINTER(GUID), C.c_void_p, U32, I32, C.c_void_p, C.POINTER(C.c_void_p)],
        "WlanRegisterNotification": [C.c_void_p, U32, I32, C.c_void_p, C.c_void_p, C.c_void_p, C.POINTER(U32)],
        "WlanFreeMemory": [C.c_void_p], "WlanCloseHandle": [C.c_void_p, C.c_void_p],
    }
    for name, args in signatures.items():
        fn = getattr(dll, name)
        fn.argtypes = args
        fn.restype = None if name == "WlanFreeMemory" else U32
    return dll


def _check(code: int, operation: str) -> None:
    if code:
        extra = " Check Windows Location privacy access and WLAN AutoConfig." if code == 5 else ""
        raise OSError(code, f"{operation} failed (Windows error {code})." + extra)


def scan_native(interface_id: str | None = None, timeout: float = 12,
                cancel: threading.Event | None = None) -> ScanResult:
    dll, handle, version = _library(), C.c_void_p(), U32()
    _check(dll.WlanOpenHandle(2, None, C.byref(version), C.byref(handle)), "WlanOpenHandle")
    result = ScanResult(source_tool="Native Wi-Fi", freshness="completed_notification")
    events, codes = {}, {}
    callback_type = C.WINFUNCTYPE(None, C.POINTER(Notification), C.c_void_p)

    def notify(pointer, context):
        n = pointer.contents
        key = bytes(n.guid).hex()
        if n.source & 8 and n.code in {7, 8} and key in events:
            codes[key] = int(n.code)
            events[key].set()

    callback = callback_type(notify)  # Strong reference survives unregister/close.
    memory, previous = C.c_void_p(), U32()
    registered = False
    try:
        _check(dll.WlanEnumInterfaces(handle, None, C.byref(memory)), "WlanEnumInterfaces")
        count = U32.from_address(memory.value).value
        if count > 64:
            raise ValueError("Invalid interface count")
        interfaces = [Interface.from_buffer_copy(C.string_at(memory.value + 8 + i * C.sizeof(Interface), C.sizeof(Interface))) for i in range(count)]
        dll.WlanFreeMemory(memory)
        memory = C.c_void_p()
        _check(dll.WlanRegisterNotification(handle, 8, 1, callback, None, None, C.byref(previous)), "WlanRegisterNotification")
        registered = True
        for interface in interfaces:
            key = bytes(interface.guid).hex()
            description = bytes(interface.description).decode("utf-16-le").split("\0", 1)[0]
            result.interfaces.append({"id": key, "description": description, "state": interface.state})
            if interface_id and key != interface_id:
                continue
            events[key] = threading.Event()
            _check(dll.WlanScan(handle, C.byref(interface.guid), None, None, None), "WlanScan")
            import time
            deadline = time.monotonic() + timeout
            while not events[key].wait(0.1) and time.monotonic() < deadline:
                if cancel and cancel.is_set():
                    raise InterruptedError("Wi-Fi scan cancelled")
            if codes.get(key) != 7:
                result.freshness = "cached_after_timeout_or_failure"
                result.warnings.append(f"Interface {key}: scan did not report success; returned BSS data may be cached.")
            _check(dll.WlanGetNetworkBssList(handle, C.byref(interface.guid), None, 3, 0, None, C.byref(memory)), "WlanGetNetworkBssList")
            try:
                size = U32.from_address(memory.value).value
                if not 8 <= size <= 16_000_000:
                    raise ValueError("Invalid BSS allocation size")
                result.access_points.extend(parse_bss_buffer(C.string_at(memory.value, size), key))
            finally:
                dll.WlanFreeMemory(memory)
                memory = C.c_void_p()
        if interface_id and not any(i["id"] == interface_id for i in result.interfaces):
            raise ValueError("Selected Wi-Fi interface is unavailable")
        if not interfaces:
            result.warnings.append("No Wi-Fi interfaces found.")
        return result
    finally:
        if memory:
            dll.WlanFreeMemory(memory)
        if registered:
            dll.WlanRegisterNotification(handle, 0, 1, None, None, None, C.byref(previous))
        dll.WlanCloseHandle(handle, None)


def current_connection() -> dict | None:
    """Read only current association attributes; no SSID identity fallback."""
    dll, handle, version = _library(), C.c_void_p(), U32()
    _check(dll.WlanOpenHandle(2, None, C.byref(version), C.byref(handle)), "WlanOpenHandle")
    memory = C.c_void_p()
    try:
        _check(dll.WlanEnumInterfaces(handle, None, C.byref(memory)), "WlanEnumInterfaces")
        count = U32.from_address(memory.value).value
        if count > 64:
            raise ValueError("Invalid interface count")
        interfaces = [Interface.from_buffer_copy(C.string_at(memory.value + 8 + i * C.sizeof(Interface), C.sizeof(Interface))) for i in range(count)]
        dll.WlanFreeMemory(memory)
        memory = C.c_void_p()
        for interface in interfaces:
            if interface.state != 1:
                continue
            size, opcode_type = U32(), U32()
            _check(dll.WlanQueryInterface(handle, C.byref(interface.guid), 7, None, C.byref(size), C.byref(memory), C.byref(opcode_type)), "WlanQueryInterface")
            try:
                # WLAN_CONNECTION_ATTRIBUTES: 2DWORD + WCHAR[256], then
                # WLAN_ASSOCIATION_ATTRIBUTES: DOT11_SSID + BSS_TYPE + BSSID.
                if not 566 <= size.value <= 4096:
                    raise ValueError("Invalid association buffer size")
                raw = C.string_at(memory.value, size.value)
                return {"bssid": ":".join(f"{b:02X}" for b in raw[560:566]),
                        "interface_id": bytes(interface.guid).hex()}
            finally:
                dll.WlanFreeMemory(memory)
                memory = C.c_void_p()
        return None
    finally:
        if memory:
            dll.WlanFreeMemory(memory)
        dll.WlanCloseHandle(handle, None)
