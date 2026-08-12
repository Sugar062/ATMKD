"""
Per-network connected device association.

IMPORTANT: nearby WiFi scanning only reveals information about each
access point — never its connected clients. This module only attempts
device discovery for the ONE network the host is currently, authorizedly
associated with (identified via ``core.network_discovery.
get_current_connection_bssid``). Every other nearby network's device
information is reported as unavailable rather than fabricated.

This is intentionally NOT a standalone "connected devices scanner" —
there is no independent entry point meant to be exposed as its own GUI
page. Call :func:`associate_devices_for_network` from the WiFi scan
workflow only, for the single matching network.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from core.device_classifier import classify_device
from core.network_discovery import DiscoveredHost, discover_hosts
from core.risk_engine import calculate_device_risk
from core.vendor_lookup import lookup_vendor
from database.models import DeviceRecord
from utils.logger import get_logger
from utils.time_utils import now_iso
from utils.validators import is_randomized_mac

logger = get_logger(__name__)

_SUSPICIOUS_HOSTNAME_PATTERNS = [
    re.compile(r"^unknown$", re.IGNORECASE),
    re.compile(r"^\s*$"),
    re.compile(r"^android-[0-9a-f]{16}$", re.IGNORECASE),
]


@dataclass
class DeviceAssociationOutcome:
    """Result of attempting to associate devices with one WiFi network."""

    devices: list[DeviceRecord] = field(default_factory=list)
    available: bool = False
    error: str | None = None
    unknown_device_count: int = 0
    suspicious_device_detected: bool = False
    duration_seconds: float = 0.0


def _is_suspicious_hostname(hostname: str) -> bool:
    return any(pattern.match(hostname) for pattern in _SUSPICIOUS_HOSTNAME_PATTERNS)


def _build_device_record(host: DiscoveredHost) -> tuple[DeviceRecord, bool, bool]:
    """Return (record, is_unknown_vendor, is_suspicious)."""
    vendor = lookup_vendor(host.mac_address)
    device_type = classify_device(hostname=host.hostname, vendor=vendor)
    vendor_unknown = vendor == "Unknown"
    suspicious_hostname = _is_suspicious_hostname(host.hostname)
    randomized = is_randomized_mac(host.mac_address)
    is_suspicious = suspicious_hostname or randomized

    device_risk = calculate_device_risk(
        vendor_unknown=vendor_unknown,
        randomized_mac=randomized,
        suspicious_hostname=suspicious_hostname,
    )

    record = DeviceRecord(
        hostname=host.hostname or "Unknown",
        ip_address=host.ip_address,
        mac_address=host.mac_address,
        vendor=vendor,
        device_type=device_type,
        operating_system="Unknown",  # best-effort only; no active OS fingerprinting
        first_seen=now_iso(),
        last_seen=now_iso(),
        status="Online",
        response_time=host.response_time,
        risk_level=device_risk.level,
        risk_score=device_risk.score,
        reasons=device_risk.reasons,
    )
    return record, vendor_unknown, is_suspicious


def associate_devices_for_network(*, is_current_connection: bool) -> DeviceAssociationOutcome:
    """
    Attempt to discover and associate devices for ONE WiFi network.

    Only call this with ``is_current_connection=True`` — i.e. for the
    network whose BSSID matches ``get_current_connection_bssid()``. For
    every other nearby network, skip this call entirely and mark
    ``device_info_available=False`` on the NetworkRecord; do not call
    this function speculatively for networks the host isn't authorized
    to inspect.
    """
    start = time.monotonic()

    if not is_current_connection:
        return DeviceAssociationOutcome(
            available=False,
            error="Not detectable with current scan method — host is not connected to this network.",
        )

    discovery = discover_hosts()
    if discovery.error and not discovery.hosts:
        return DeviceAssociationOutcome(
            available=False,
            error=discovery.error,
            duration_seconds=discovery.duration_seconds,
        )

    devices: list[DeviceRecord] = []
    unknown_count = 0
    any_suspicious = False
    for host in discovery.hosts:
        record, is_unknown, is_suspicious = _build_device_record(host)
        devices.append(record)
        if is_unknown:
            unknown_count += 1
        if is_suspicious:
            any_suspicious = True

    duration = time.monotonic() - start
    logger.info(
        "Associated %d device(s) with the current network in %.2fs (%d unknown)",
        len(devices),
        duration,
        unknown_count,
    )
    return DeviceAssociationOutcome(
        devices=devices,
        available=True,
        error=None,
        unknown_device_count=unknown_count,
        suspicious_device_detected=any_suspicious,
        duration_seconds=duration,
    )
