"""Structural and limited deterministic semantic checks for model output."""
import re

from jsonschema import Draft202012Validator

from collector.management import EVENT_FIELDS
from ai_core.input import reject_identifiers, schema
from processing.connected import observations as connected_observations
from processing.technical_rules import AKMS, CIPHERS, FAMILIES, KNOWLEDGE, known, profiles, selectors

MANAGEMENT_TOPICS = {"evidence.advanced_management", "wifi.association_observations", "wifi.disconnect_observations"}

SEVERITY = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
# Catch direct unsupported assertions. This is not a natural-language verifier.
UNSUPPORTED_ASSERTION = re.compile(
    r"\b(?:password (?:strength )?is (?:weak|strong)|"
    r"(?:wps )?pin (?:is )?(?:enabled|disabled|vulnerable)|"
    r"firmware (?:is )?(?:current|outdated|vulnerable)|"
    r"(?:clients?|stations?) (?:have |has )?(?:negotiated|authenticated successfully)|"
    r"pmf (?:was|is) negotiated|"
    r"association (?:request |response )?(?:proves|establishes) (?:successful |completed )?(?:authentication|connection|negotiation)|"
    r"(?:deauthentication|disassociation) (?:event |frame )?(?:proves|confirms|was) (?:an? )?attack|"
    r"(?:no|zero) attacks? (?:occurred|took place)|"
    r"(?:absolutely|completely) secure)\b", re.I)


def supports_category(features, category):
    if category in {"cipher", "akm"}:
        return bool(selectors(features, CIPHERS if category == "cipher" else AKMS) - {"unknown"})
    return any(known(features, field) is not None for field in FAMILIES[category])


def asserts_unobserved(text):
    for match in UNSUPPORTED_ASSERTION.finditer(text):
        before = re.split(r"[.!?;]", text[:match.start()])[-1][-70:]
        if not re.search(r"(?i)\b(whether|unknown|unverified|cannot confirm|cannot determine|not established)\b", before):
            return True
    return False


def validate_ai_output(result: dict, evidence: dict, knowledge: list[dict]) -> None:
    Draft202012Validator(schema("ai_output.schema.json")).validate(result)
    if result["assessment_id"] != evidence["assessment_id"]:
        raise ValueError("AI output assessment_id does not match input evidence")
    if result["analysis_status"] == "error":
        return
    variants = {v["evidence_id"]: v["features"] for v in evidence.get("advertised_security", [])}
    evidence_ids = set(variants)
    observations = evidence.get("observations", {})
    event_refs = {ref: event for event in observations.get("connection_events", [])
                  for ref in event.get("evidence_refs", [])}
    advanced = "advanced_passive" in observations
    evidence_ids.update(event_refs)
    connected_refs = connected_observations(evidence["connected"]) if "connected" in evidence else {}
    contradicted_policies = {check["evidence_id"] for check in evidence.get("connected", {}).get("verification", [])
                             if check["expected_access"] == "blocked" and check["observed"] == "reachable"}
    evidence_ids.update(connected_refs)
    knowledge_ids = {item["knowledge_id"] for item in knowledge}
    findings = result["findings"] + result["positive_findings"]
    disagreements = result.get("rule_disagreements", [])
    for item in findings + disagreements:
        if set(item["evidence_refs"]) - evidence_ids or set(item["knowledge_refs"]) - knowledge_ids:
            raise ValueError("Unknown references in AI output")

    risk = result["overall_risk"]
    state = result.get("evidence_state")
    strict = result["schema_version"] == "1.1.0"
    severity = [item["severity"] for item in result["findings"] if item["severity"] in SEVERITY]
    if risk in SEVERITY and risk not in severity:
        raise ValueError("Overall risk needs a finding with matching severity")
    if severity and (risk not in SEVERITY or SEVERITY[risk] < max(SEVERITY[s] for s in severity)):
        raise ValueError("Finding severity contradicts overall risk")
    quality = evidence.get("assessment_context", {}).get("evidence_quality")
    if risk in SEVERITY and quality == "NO_EVIDENCE":
        raise ValueError("No evidence cannot support a risk rating")
    if strict:
        if (risk == "INSUFFICIENT_EVIDENCE") != (state == "INSUFFICIENT"):
            raise ValueError("Evidence state and risk abstention disagree")
        if quality == "NO_EVIDENCE" and state != "INSUFFICIENT":
            raise ValueError("No evidence cannot support a risk rating")
        if quality == "PARTIAL_EVIDENCE" and state == "SUFFICIENT_FOR_FINDINGS":
            raise ValueError("Partial evidence must retain the coverage limitation")
    for item in findings:
        if not item["evidence_refs"] or (strict and not item["knowledge_refs"]):
            raise ValueError("Finding lacks grounded evidence or knowledge")
        category = item["category"]
        if category in {"connected_observation", "connected_policy"}:
            if category == "connected_policy":
                if (not strict or "severity" not in item or item["claim"] != {"field": "observed", "value": "reachable"}
                        or not set(item["evidence_refs"]) <= contradicted_policies):
                    raise ValueError("Connected policy findings require direct reachability against an explicitly blocked path")
            elif not strict or "severity" in item:
                raise ValueError("Connected metadata supports scoped observations only")
            for ref in item["evidence_refs"]:
                claim = item["claim"]
                observed = connected_refs.get(ref, {}).get(claim["field"])
                if (observed is None or observed[1] not in item["knowledge_refs"]
                        or type(claim["value"]) is not type(observed[0]) or claim["value"] != observed[0]):
                    raise ValueError("Connected claim does not match its observed field and Knowledge ID")
        elif category == "management_event":
            if not advanced or "severity" in item or not strict or not set(item["knowledge_refs"]) & MANAGEMENT_TOPICS:
                raise ValueError("Management metadata supports scoped observations only")
            for ref in item["evidence_refs"]:
                event = event_refs.get(ref)
                claim = item["claim"]
                actual = known(event["features"], claim["field"]) if event else None
                if claim["field"] not in EVENT_FIELDS or type(actual) is not int or type(claim["value"]) is not int or actual != claim["value"]:
                    raise ValueError("Management claim does not match its observed fixed field")
        elif category in FAMILIES:
            if item["knowledge_refs"] and not set(item["knowledge_refs"]) & KNOWLEDGE[category]:
                raise ValueError("Knowledge reference does not support the finding category")
            for ref in item["evidence_refs"]:
                features = variants.get(ref, {})
                if advanced and ref in event_refs and category in {"akm", "cipher", "pmf"} and "severity" not in item:
                    features = event_refs[ref]["features"]
                if not supports_category(features, category):
                    raise ValueError("Evidence reference has no decoded field for the finding category")
                if strict:
                    claim = item["claim"]
                    observed = known(features, claim["field"])
                    if (claim["field"] not in FAMILIES[category] or observed is None
                            or type(observed) is not type(claim["value"]) or observed != claim["value"]):
                        raise ValueError("Finding claim does not match its referenced decoded value")
            cited_profiles = set(item["knowledge_refs"]) & KNOWLEDGE["protocol"] - {"wifi.protocol", "wifi.rsn"}
            observed_profiles = {key for ref in item["evidence_refs"] for key in profiles(variants.get(ref, {}))}
            if strict and cited_profiles - observed_profiles:
                raise ValueError("Cited profile is not supported by the referenced variant")
            if strict and category == "wps" and "severity" in item:
                raise ValueError("Advertisement metadata cannot establish a WPS risk finding")
        elif strict:
            raise ValueError("Finding category is outside the advertisement assessment scope")
        if strict and item.get("severity") not in SEVERITY and "severity" in item:
            raise ValueError("Use unknown_information for unsupported risk findings")

    checks = evidence.get("assessment_context", {}).get("technical_checks", [])
    for item in disagreements:
        matched = [check for check in checks if check["rule_id"] == item["rule_id"]
                   and set(item["evidence_refs"]) <= set(check["evidence_refs"])]
        if not matched:
            raise ValueError("Disagreement must refer to a check and its evidence")
        if not any(set(item["knowledge_refs"]) & (set(check.get("knowledge_refs", []))
                   | KNOWLEDGE.get(check["rule_id"].removeprefix("observe."), set()))
                   for check in matched):
            raise ValueError("Disagreement lacks relevant knowledge")
    text = [result["summary"]]
    for item in findings + disagreements:
        text.extend(item[key] for key in ("observation", "reasoning", "recommendation", "explanation") if key in item)
    text.extend(result["limitations"])
    text.extend(str(value) for value in result["unknown_information"])
    if any(asserts_unobserved(part) for part in text):
        raise ValueError("AI output asserts something outside the supported observation scope")
    reject_identifiers(result)
