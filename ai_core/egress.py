"""Allowlist capture-derived fields at the model transport boundary."""
import re

from collector.classification import NAMES
from collector.scope import ADVANCED_LIMITATIONS, CAPTURE_LIMITATIONS, LIVE_LIMITATIONS, SHARING_LIMITATION
from collector.management import EVENT_FIELDS
from collector.security import FIELDS, AKM, CIPHER
from processing.technical_rules import AKMS, CIPHERS
from processing.connected import LIMITATIONS as CONNECTED_LIMITATIONS, PASSIVE_UNAVAILABLE, validate_connected
from ai_core.input import schema
from jsonschema import Draft202012Validator

SUITES = set(AKMS + CIPHERS)
CAPABILITIES = {"ht", "vht", "he_mac", "he_phy", "he_advertised"}
FEATURES = set(FIELDS) | SUITES | {"security_protocol", "advertised_channel", "wps_advertisement"}
MISSING = FEATURES | {"password_strength", "firmware", "router_admin_state", "wps_pin_enabled", "connection_events", "negotiated_security", "advertised_security"}
LIMITATIONS = {*CAPTURE_LIMITATIONS, *LIVE_LIMITATIONS, *ADVANCED_LIMITATIONS, *CONNECTED_LIMITATIONS, PASSIVE_UNAVAILABLE, SHARING_LIMITATION}
REFERENCE = re.compile(r"(?:advertisement-[0-9]{1,5}|observation-[0-9]{1,3}-[0-9]{1,6})")


def validate_feature_values(features, allowed):
    for field, feature in features.items():
        if field not in allowed:
            raise ValueError("Unexpected field in capture projection")
        value = feature["value"]
        if value is None:
            continue
        if field in SUITES:
            labels = AKM if field in AKMS else CIPHER
            if not isinstance(value, list) or any(
                not isinstance(item, dict) or set(item) != {"type", "oui", "name"}
                or any(item[key] is not None and type(item[key]) is not int for key in ("type", "oui"))
                or item["name"] not in (*labels.values(), "unknown")
                for item in value
            ):
                raise ValueError("Unexpected suite data in capture projection")
        elif field == "security_protocol":
            if not isinstance(value, list) or any(item not in ("RSN", "WPA") for item in value):
                raise ValueError("Unexpected protocol data in capture projection")
        elif field in CAPABILITIES:
            if type(value) is not bool:
                raise ValueError("Raw capability data cannot be sent")
        elif type(value) not in (bool, int):
            raise ValueError("Unexpected value in capture projection")


def validate_capture_egress(evidence):
    """Refuse unrecognized content rather than stripping data from a confirmed input."""
    if not re.fullmatch(r"assessment_[0-9a-f]{32}", evidence["assessment_id"]):
        raise ValueError("Expected generated assessment ID")
    if evidence["target"]["band"] not in {None, "2.4 GHz", "5 GHz", "6 GHz", "other"}:
        raise ValueError("Unrecognized band value")
    if set(evidence["limitations"]) - LIMITATIONS:
        raise ValueError("Unrecognized capture limitation text")
    if connected := evidence.get("connected"):
        Draft202012Validator(schema("compact_input.schema.json")["$defs"]["connected"]).validate(connected)
        validate_connected(connected)
    refs = []
    for variant in evidence["advertised_security"]:
        refs.append(variant["evidence_id"])
        validate_feature_values(variant["features"], FEATURES)
        validate_feature_values(variant["wireless_capabilities"], CAPABILITIES)
    observations = evidence["observations"]
    if observations["negotiated_security"]["value"] is not None:
        raise ValueError("Negotiated security is outside the capture projection")
    for event in observations["connection_events"]:
        refs.extend(event["evidence_refs"])
        validate_feature_values(event["features"], FEATURES | set(EVENT_FIELDS))
    if any(not REFERENCE.fullmatch(ref) for ref in refs):
        raise ValueError("Unrecognized capture reference")
    for group in evidence["missing_information"]:
        if set(group) != {"reason", "fields"} or group["reason"] not in {
            "not observed or unsupported", "not obtainable from passive advertisements",
            "not_observed", "unsupported", "malformed", "not_applicable", "unknown", "insufficient_exchange_evidence",
        } or set(group["fields"]) - MISSING:
            raise ValueError("Unexpected missing-evidence metadata")
    known_conflicts = {"features." + key for key in FEATURES | {"ssid"}} | {
        "wireless_capabilities." + key for key in CAPABILITIES}
    for conflict in evidence["conflicting_evidence"]:
        if (set(conflict) != {"field", "variant_refs"} or conflict["field"] not in known_conflicts
                or not set(conflict["variant_refs"]) <= set(refs)):
            raise ValueError("Unexpected conflict metadata")
    stats = evidence["observations"]["frame_statistics"]
    if set(stats) - {"total_frames", "ieee80211_frames", "protected_frames", "retry_frames", "frame_types", "subtypes"}:
        raise ValueError("Unexpected frame statistics fields")
    for key, value in stats.items():
        if key == "frame_types":
            if set(value) - {"Management", "Control", "Data", "Extension"} or any(type(n) is not int for n in value.values()):
                raise ValueError("Unexpected frame type statistics")
        elif key == "subtypes":
            if any((name not in NAMES.values() and not name.isdecimal()) or type(n) is not int
                   for name, n in value.items()):
                raise ValueError("Unexpected frame subtype statistics")
        elif type(value) is not int:
            raise ValueError("Unexpected frame statistics value")
    rssi = evidence["radio_environment"]["rssi_dbm"]
    if set(rssi) - {"min", "max", "samples"} or any(n is not None and type(n) is not int for n in rssi.values()):
        raise ValueError("Unexpected radio metadata")
