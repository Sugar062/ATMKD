"""Conservative summaries of unpaired management events and advertisement comparisons."""
from collections import Counter

from .technical_rules import known


def suite_set(values):
    if not values or any(item.get("name") == "unknown" for item in values):
        return None
    return {(item["oui"], item["type"]) for item in values}


def summarize_management(events, variants):
    counts = Counter()
    failures = []
    disconnects = []
    inconsistencies = []
    for event in events:
        role, refs, features = event["role"], event["evidence_refs"], event["features"]
        counts[role] += event["count"]
        status = known(features, "authentication_response_status")
        if role == "authentication_response" and status is not None and status != 0:
            # SAE status 76 and 126 can be negotiation/control indications.
            method = known(features, "authentication_method")
            if method is not None and not (method == 3 and status in {76, 126}):
                failures.append(dict(status_code=status, authentication_method=method, evidence_refs=refs))
        if role in {"deauthentication_observed", "disassociation_observed"}:
            disconnects.append(dict(role=role, reason_code=known(features, "disconnect_reason"), evidence_refs=refs))
        if role not in {"association_requested", "reassociation_requested"} or not variants:
            continue
        variant_refs = [variant["evidence_id"] for variant in variants]
        for field in ("akm_suites", "pairwise_ciphers"):
            requested = suite_set(known(features, field))
            offered = [suite_set(known(variant["features"], field)) for variant in variants]
            # Flag only when every observed variant was comparable and none overlapped.
            if requested and all(suites and not (requested & suites) for suites in offered):
                inconsistencies.append(dict(field=field, requested_refs=refs, advertised_refs=variant_refs))
        capable = known(features, "pmf_capable")
        if capable is False and all(known(v["features"], "pmf_required") is True for v in variants):
            inconsistencies.append(dict(field="pmf_capable", requested_refs=refs, advertised_refs=variant_refs))
    return {
        "event_counts": dict(counts),
        "authentication_failures": failures,
        "disconnect_events": disconnects,
        "advertisement_inconsistencies": inconsistencies,
        "negotiation_status": "unknown",
    }
