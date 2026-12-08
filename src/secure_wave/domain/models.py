"""Small, serializable collection models; missing security fields stay absent."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from uuid import uuid4


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def identifier(prefix: str) -> str:
    return prefix + "-" + uuid4().hex


@dataclass
class AccessPoint:
    ssid: str
    bssid: str
    interface_id: str
    source_tool: str
    observed_at: str = field(default_factory=timestamp)
    security: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    access_points: list[AccessPoint] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    interfaces: list[dict] = field(default_factory=list)
    scan_id: str = field(default_factory=lambda: identifier("scan"))
    observed_at: str = field(default_factory=timestamp)
    source_tool: str = ""
    freshness: str = "unknown"
