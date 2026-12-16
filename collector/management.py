"""Interpret only bounded, non-identifying management metadata."""

from .classification import first
from .normalization import boolean, number
from .passive_capture import ACTION, DISCONNECTS, EVENTS, REQUESTS, RESPONSES
from .security import extract, feature

SECURITY_FIELDS = ("rsn_version", "akm_suites", "pairwise_ciphers", "group_cipher",
                   "group_management_cipher", "pmf_capable", "pmf_required", "sae_hash_to_element")
EVENT_FIELDS = {
    "authentication_method": "wlan.fixed.auth.alg",
    "authentication_sequence": "wlan.fixed.auth_seq",
    "authentication_response_status": "wlan.fixed.status_code",
    "association_status": "wlan.fixed.status_code",
    "reassociation_status": "wlan.fixed.status_code",
    "disconnect_reason": "wlan.fixed.reason_code",
    "action_category": "wlan.fixed.category_code",
    "action_code": "wlan.fixed.action_code",
}
ROLES = {"authentication_observed", "authentication_response", "association_requested", "association_response",
         "reassociation_requested", "reassociation_response", "deauthentication_observed",
         "disassociation_observed", "sa_query_observed"}


def event_feature(row, name, unsupported):
    field = EVENT_FIELDS[name]
    raw = first(row, field)
    value = number(raw)
    item = feature(value, [field])
    if value is None:
        item["reason"] = ("unsupported" if field in unsupported else
                          "malformed" if raw is not None else "not_observed")
    return item


def management_event(row, subtype, reference, target, unsupported):
    if subtype not in EVENTS or boolean(first(row, "wlan.fc.protected")) is True:
        return None
    transmitter = (first(row, "wlan.ta") or "").lower()
    receiver = (first(row, "wlan.ra") or "").lower()
    if (transmitter or receiver) and (transmitter == target) == (receiver == target):
        return None
    if subtype in RESPONSES and (transmitter or receiver) and transmitter != target:
        return None
    if subtype in REQUESTS and (transmitter or receiver) and receiver != target:
        return None
    fields = []
    features = {}
    if subtype == 11:
        role = "authentication_response" if transmitter == target else "authentication_observed"
        fields = ["authentication_method", "authentication_sequence"]
        if role == "authentication_response":
            fields.append("authentication_response_status")
    elif subtype in REQUESTS:
        role = "association_requested" if subtype == 0 else "reassociation_requested"
        decoded = extract(row, unsupported)
        features.update({name: decoded[name] for name in SECURITY_FIELDS})
    elif subtype in RESPONSES:
        role = "association_response" if subtype == 1 else "reassociation_response"
        fields = ["association_status" if subtype == 1 else "reassociation_status"]
        decoded = extract(row, unsupported)
        features.update({name: decoded[name] for name in SECURITY_FIELDS})
    elif subtype in DISCONNECTS:
        role = "deauthentication_observed" if subtype == 12 else "disassociation_observed"
        fields = ["disconnect_reason"]
    else:
        if number(first(row, EVENT_FIELDS["action_category"])) != 8:
            return None
        role = "sa_query_observed"
        fields = ["action_category", "action_code"]
    features.update({name: event_feature(row, name, unsupported) for name in fields})
    if subtype == ACTION and features["action_code"]["status"] == "known" and features["action_code"]["value"] not in (0, 1):
        return None
    evidence_id = f'observation-{subtype}-{reference["frame_number"]}'
    for value in features.values():
        value["evidence_refs"] = [evidence_id]
    return {"subtype": subtype, "reference": reference, "role": role, "features": features, "metadata": {}}
