"""
Local network host discovery for the authorized subnet (Section 13).

Prefers Scapy-based ARP requests when Scapy (and sufficient privileges)
are available; falls back to the system ARP cache (`arp -a`) otherwise.
This module only ever probes hosts already present on the user's own
local subnet — it performs no scanning of remote/external networks.
"""

from __future__ import annotations

import re
import socket
import time
from dataclasses import dataclass, field

from config.settings import settings
from utils.logger import get_logger
from utils.network_utils import current_platform, get_local_ip, guess_subnet_cidr, run_command
from utils.validators import is_valid_ipv4, normalize_mac

logger = get_logger(__name__)

try:
    from scapy.all import ARP, Ether, srp  # type: ignore

    _SCAPY_AVAILABLE = True
except ImportError:  # pragma: no cover - environment-dependent
    _SCAPY_AVAILABLE = False


@dataclass
class DiscoveredHost:
    ip_address: str
    mac_address: str
    hostname: str = "Unknown"
    response_time: float | None = None


@dataclass
class DiscoveryOutcome:
    hosts: list[DiscoveredHost] = field(default_factory=list)
    duration_seconds: float = 0.0
    error: str | None = None
    method: str = "unavailable"


# ---------------------------------------------------------------------------
# Current connection detection — identifies which nearby network (if any)
# this host is actually, authorizedly associated with. Device discovery is
# only ever attempted for that one network; every other nearby network's
# device count is reported as unavailable rather than guessed.
# ---------------------------------------------------------------------------
def get_current_connection_bssid() -> str | None:
    """Best-effort detection of the BSSID this host is currently connected to."""
    plat = current_platform()
    try:
        if plat == "windows":
            return _current_bssid_windows()
        if plat == "linux":
            return _current_bssid_linux()
        if plat == "darwin":
            return _current_bssid_macos()
    except Exception as exc:  # noqa: BLE001 - detection must never crash the app
        logger.warning("Could not determine current WiFi connection: %s", exc)
    return None


def _current_bssid_windows() -> str | None:
    output = run_command(["netsh", "wlan", "show", "interfaces"])
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("BSSID"):
            match = re.search(r"([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}", line)
            if match:
                return normalize_mac(match.group(0))
    return None


def _current_bssid_linux() -> str | None:
    output = run_command(["nmcli", "-t", "-f", "active,bssid", "dev", "wifi"])
    for line in output.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) >= 2 and parts[0].strip().lower() == "yes":
            return normalize_mac(parts[1].replace("\\:", ":"))
    # Fallback: iwgetid reports the AP's BSSID for the active connection.
    output = run_command(["iwgetid", "-a"])
    match = re.search(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", output)
    return normalize_mac(match.group(0)) if match else None


def _current_bssid_macos() -> str | None:
    output = run_command([_AIRPORT_PATH_FOR_STATUS, "-I"])
    for line in output.splitlines():
        if "BSSID" in line and ":" in line:
            match = re.search(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", line)
            if match:
                return normalize_mac(match.group(0))
    return None


_AIRPORT_PATH_FOR_STATUS = (
    "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
)


def _resolve_hostname(ip_address: str) -> str:
    try:
        return socket.gethostbyaddr(ip_address)[0]
    except (socket.herror, socket.gaierror, OSError):
        return "Unknown"


def _discover_with_scapy(subnet_cidr: str, timeout: int) -> list[DiscoveredHost]:
    hosts: list[DiscoveredHost] = []
    # Import Scapy symbols locally to avoid "possibly unbound" warnings
    # when Scapy isn't available in the static analysis environment.
    try:
        from scapy.all import Ether, ARP, srp  # type: ignore
    except Exception:  # pragma: no cover - runtime/import dependent
        raise
    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet_cidr)
    start = time.monotonic()
    answered, _ = srp(request, timeout=timeout, verbose=False)
    for _, received in answered:
        response_time = time.monotonic() - start
        ip_address = received.psrc
        mac_address = normalize_mac(received.hwsrc)
        hosts.append(
            DiscoveredHost(
                ip_address=ip_address,
                mac_address=mac_address,
                hostname=_resolve_hostname(ip_address),
                response_time=round(response_time, 4),
            )
        )
    return hosts


def _discover_with_arp_cache() -> list[DiscoveredHost]:
    """Fallback: read the OS ARP cache instead of actively probing."""
    plat = current_platform()
    if plat == "windows":
        output = run_command(["arp", "-a"])
        pattern = re.compile(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f\-]{17})\s+\w+"
        )
    else:
        output = run_command(["arp", "-a"])
        pattern = re.compile(
            r"\(( \d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9A-Fa-f:]{17})".replace(" ", "")
        )

    hosts: list[DiscoveredHost] = []
    for ip_address, mac_address in pattern.findall(output):
        if not is_valid_ipv4(ip_address):
            continue
        hosts.append(
            DiscoveredHost(
                ip_address=ip_address,
                mac_address=normalize_mac(mac_address),
                hostname=_resolve_hostname(ip_address),
            )
        )
    return hosts


def discover_hosts() -> DiscoveryOutcome:
    """Discover live hosts on the authorized local subnet."""
    start = time.monotonic()
    local_ip = get_local_ip()
    subnet_cidr = guess_subnet_cidr(local_ip)

    if not subnet_cidr:
        return DiscoveryOutcome(
            error="Could not determine local subnet (no active network connection).",
        )

    try:
        if _SCAPY_AVAILABLE:
            hosts = _discover_with_scapy(subnet_cidr, settings.device_scan_timeout_seconds)
            method = "scapy_arp"
            if not hosts:
                # Scapy ran but found nothing (e.g. insufficient privileges) -
                # fall back to the passive ARP cache read.
                hosts = _discover_with_arp_cache()
                method = "arp_cache_fallback"
        else:
            hosts = _discover_with_arp_cache()
            method = "arp_cache"
        error = None
        if not hosts:
            error = "No devices found on the local network."
    except PermissionError:
        logger.warning("Insufficient privileges for raw ARP scanning; using ARP cache.")
        hosts = _discover_with_arp_cache()
        method = "arp_cache_fallback"
        error = None if hosts else "No devices found (raw scanning requires elevated privileges)."
    except Exception as exc:  # noqa: BLE001 - never let discovery crash the app
        logger.error("Unexpected error during device discovery: %s", exc)
        hosts, method, error = [], "error", f"Unexpected discovery error: {exc}"

    duration = time.monotonic() - start
    logger.info(
        "Device discovery complete: %d hosts in %.2fs (method=%s)",
        len(hosts),
        duration,
        method,
    )
    return DiscoveryOutcome(hosts=hosts, duration_seconds=duration, error=error, method=method)
