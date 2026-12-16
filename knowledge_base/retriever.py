"""Deterministic retrieval based on decoded fields and per-variant profiles."""
import json
from pathlib import Path

from processing.technical_rules import AKMS, CIPHERS, PMF, known, profiles, selectors
from processing.connected import observations as connected_observations

ROOT = Path(__file__).resolve().parent
DEFAULT_CONTEXT_BYTES = 32_000


def retrieve_knowledge(evidence: dict, enabled: bool = True, limit: int = 6,
                       max_bytes: int | None = None) -> list[dict]:
    if not enabled:
        return []
    if max_bytes is None:
        advanced = "advanced_passive" in evidence.get("observations", {})
        max_bytes = DEFAULT_CONTEXT_BYTES + (8000 if advanced else 0) + (6000 if "connected" in evidence else 0)
    index = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))["knowledge"]
    catalog = {item["id"]: item for item in index}
    required = {"evidence.passive_capture", "assessment.risk_uncertainty"}
    optional = {}
    for variant in evidence.get("advertised_security", []):
        features = variant["features"]
        akm = selectors(features, AKMS)
        cipher = selectors(features, CIPHERS)
        required.update(profiles(features))
        if akm:
            required.add("wifi.akm")
        if {"PSK", "SAE"} <= akm:
            required.add("wifi.transition")
        if akm & {"PSK", "FT-PSK", "PSK-SHA256"}:
            optional["wifi.psk"] = 3
        if akm & {"SAE", "FT-SAE", "SAE-extended", "FT-SAE-extended"}:
            optional["wifi.sae"] = 3
        if cipher:
            required.add("wifi.cipher")
        if "TKIP" in cipher:
            required.add("wifi.wpa")
        if cipher & {"WEP40", "WEP104"}:
            required.add("wifi.wep")
        if any(type(known(features, bit)) is bool for bit in PMF):
            required.add("wifi.pmf")
        if known(features, "rsn_version") is not None:
            required.add("wifi.rsn")
        if known(features, "wps_advertisement") is True:
            required.add("wifi.wps")
        elif "wps_advertisement" in features:
            optional["wifi.wps"] = 1
        if known(features, "security_protocol"):
            optional["wifi.protocol"] = 2
    observations = evidence.get("observations", {})
    events = observations.get("connection_events", [])
    if events:
        roles = {event.get("role") for event in events}
        if observations.get("advanced_passive") is not None:
            required.add("evidence.advanced_management")
            if any(role and role.startswith(("association_", "reassociation_")) for role in roles):
                required.add("wifi.association_observations")
            if roles & {"deauthentication_observed", "disassociation_observed"}:
                required.add("wifi.disconnect_observations")
            if any(any(type(known(event["features"], bit)) is bool for bit in PMF) for event in events):
                required.add("wifi.pmf")
        else:
            required.add("wifi.authentication")
    if connected := evidence.get("connected"):
        required.add("evidence.connected_limits")
        required.update(topic for fields in connected_observations(connected).values() for _, topic in fields.values())

    result = []
    size = 2
    optional_count = 0
    ranked = sorted(required) + sorted(optional.keys() - required, key=lambda key: (-optional[key], key))
    for key in ranked:
        item = catalog[key]
        topic = dict(knowledge_id=key, topic=item["topic"], sources=item["sources"],
                     content=(ROOT / item["file"]).read_text(encoding="utf-8"))
        cost = len(json.dumps(topic, ensure_ascii=False, separators=(",", ":")).encode()) + bool(result)
        mandatory = key in required
        if size + cost > max_bytes:
            if mandatory:
                raise ValueError("Context budget cannot fit the required evidence topics")
            continue
        if not mandatory and optional_count >= limit:
            continue
        result.append(topic)
        size += cost
        optional_count += not mandatory
    return result
