"""Primary Native Wi-Fi collection with an explicit Netsh fallback."""
import platform
from secure_wave.collectors.native_wifi import scan_native
from secure_wave.collectors.netsh_scanner import scan_netsh
from secure_wave.domain.models import ScanResult


def scan_networks(interface_id=None, cancel=None) -> ScanResult:
    if platform.system() == "Linux":
        from collector.linux import scan
        return scan(interface_id, cancel)
    try:
        result = scan_native(interface_id, cancel=cancel)
        if result.access_points:
            return result
        reason = "; ".join(result.warnings) or "Native returned no BSS entries"
    except InterruptedError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        reason = str(exc)
    if cancel and cancel.is_set():
        raise InterruptedError("Wi-Fi scan cancelled")
    # Netsh cannot reliably select an interface in localized output.
    if interface_id:
        raise RuntimeError(reason + " Selected-interface scan failed; switch to All interfaces for Netsh fallback.")
    try:
        result = scan_netsh()
        result.warnings.insert(0, "Native unavailable: " + reason)
        return result
    except (OSError, RuntimeError, ValueError) as exc:
        return ScanResult(warnings=[reason, str(exc)], source_tool="unavailable")
