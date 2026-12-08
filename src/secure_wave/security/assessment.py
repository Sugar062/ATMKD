"""18 small rule checks and max-severity aggregation; no score or probability."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from secure_wave.domain.models import identifier, timestamp
from secure_wave.normalization.evidence import EvidenceView, validate_snapshot
from secure_wave.security.catalog import CRITERIA_VERSION, RISK_POLICY_VERSION, RULES

PASS, FAIL, UNKNOWN, NA, OUT = "PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE", "NOT_ASSESSED"
LEGACY = {"WEP", "WEP40", "WEP104", "TKIP"}
MODERN = {"CCMP", "CCMP-256", "GCMP", "GCMP-256"}
KNOWN = {"Open", "OWE", "WEP", "WPA1", "WPA2-Personal", "WPA2-Enterprise", "WPA3-Personal", "WPA3-Enterprise", "WPA2/WPA3-Transition", "RSN-Enterprise"}
WPA2 = {"WPA2-Personal", "WPA2-Enterprise"}
WPA3 = {"WPA3-Personal", "WPA3-Enterprise"}
ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def _check(rule: str, v: EvidenceView) -> tuple[str, str | None, str]:
    def answer(status, detail, severity=None):
        return status, severity, detail

    p = v.get("protocol") if rule in {"OPEN-001", "OWE-001", "PROT-001", "PROT-002", "ENC-001", "ENC-002", "MODE-001", "PMF-001", "PMF-002", "PASS-001", "ENT-001"} else None
    if rule == "OPEN-001":
        if p == "Open":
            c = v.get("cipher_summary")
            return answer(FAIL, "Traditional Open with no link encryption.", "HIGH") if c == "NONE" else answer(UNKNOWN, "Open authentication alone does not establish absence of encryption.")
        return answer(PASS, "A recognized encrypted link is advertised; other rules still apply.") if p in KNOWN else answer(UNKNOWN, "Security protocol is not established.")
    if rule == "OWE-001":
        return answer(PASS, "OWE advertised: encrypted but unauthenticated access.") if p == "OWE" else answer(NA if p in KNOWN else UNKNOWN, "OWE is not advertised or is not established.")
    if rule in {"PROT-001", "PROT-002"}:
        bad = p == ("WEP" if rule == "PROT-001" else "WPA1")
        if rule == "PROT-002":
            bad = bad or v.get("wpa1_offered", optional=True) is True
        if bad:
            return answer(FAIL, "Legacy protocol is offered.", "HIGH")
        return answer(PASS if p in KNOWN else UNKNOWN, "No matching legacy protocol established in the supplied configuration.")
    if rule in {"ENC-001", "ENC-002"}:
        pair, group, complete = v.get("pairwise_ciphers"), v.get("group_cipher"), v.get("cipher_suites_complete")
        summary, legacy_offer = v.get("cipher_summary", optional=True), v.get("legacy_cipher_offered", optional=True)
        legacy = bool(set(pair or []) & LEGACY) or group in LEGACY or summary in LEGACY or legacy_offer is True
        if p == "Open" and summary == "NONE":
            return answer(NA, "No encrypted data cipher on traditional Open.")
        if legacy:
            return answer(FAIL, "A WEP/TKIP data cipher is offered.", "HIGH") if rule == "ENC-001" else answer(NA, "Legacy cipher is handled by WIFI-ENC-001.")
        if complete is True and pair and set(pair) <= MODERN and group in MODERN and p in KNOWN and p not in {"WEP", "WPA1", "Open"}:
            return answer(PASS, "Complete supplied data-cipher lists contain recognized modern suites.")
        return answer(UNKNOWN, "Full supported pairwise/group cipher lists are not established; AES summary is insufficient.")
    if rule == "MODE-001":
        if p in {"WEP", "WPA1"}:
            return answer(NA, "Legacy link is handled by the legacy rules.")
        required = v.get("require_wpa3_only")
        if required is False:
            return answer(NA, "WPA3-only is not required by the supplied project/network policy.")
        if required is None or p not in WPA2 | WPA3 | {"WPA2/WPA3-Transition"}:
            return answer(UNKNOWN, "WPA3-only policy or supported mode is not established.")
        return answer(PASS, "WPA3-only mode satisfies the stated policy.") if p in WPA3 else answer(FAIL, "WPA2 fallback conflicts with the stated WPA3-only policy.", "MEDIUM")
    if rule in {"PMF-001", "PMF-002"}:
        applicable = WPA3 | {"WPA2/WPA3-Transition"} if rule == "PMF-001" else WPA2
        if p in KNOWN - applicable and p not in {"OWE", "RSN-Enterprise"}:
            return answer(NA, "This PMF rule does not apply to the identified mode.")
        if p not in applicable:
            return answer(UNKNOWN, "Supported exact PMF mode is not established; OWE/unsupported profiles need separate verification.")
        capable, required = v.get("pmf_capable"), v.get("pmf_required")
        if capable is None or required is None or (required and not capable):
            return answer(UNKNOWN, "PMF bits are missing, conflicting or invalid.")
        if rule == "PMF-002":
            return answer(PASS, "WPA2 PMF hardening: no additional recommendation." if required else "Valid WPA2 configuration; consider enabling/requiring PMF with compatible clients.")
        if p == "WPA2/WPA3-Transition":
            if required:
                return answer(UNKNOWN, "Transition mode/required-PMF mismatch; do not mislabel this as missing PMF.")
            return answer(PASS, "Transition mode advertises PMF capable, not required.") if capable else answer(FAIL, "Supported transition mode lacks PMF capability.", "HIGH")
        return answer(PASS, "WPA3-only mode advertises required PMF.") if capable and required else answer(FAIL, "Supported WPA3-only mode does not require PMF.", "HIGH")
    if rule == "WPS-001":
        if v.get("wps_supported", optional=True) is False:
            return answer(NA, "WPS/PIN is explicitly unsupported.")
        pin = v.get("wps_pin_enabled")
        return answer(UNKNOWN, "Advertisement/PBC does not establish external PIN registrar status.") if pin is None else answer(FAIL, "External PIN registrar is reported enabled.", "MEDIUM") if pin else answer(PASS, "External PIN registrar is explicitly disabled.")
    if rule == "WPS-002":
        advertised = v.get("wps_advertised")
        if advertised is True:
            return answer(PASS, "WPS advertisement observed; verify PIN configuration separately.")
        if v.get("wps_supported", optional=True) is False:
            return answer(NA, "WPS explicitly not applicable.")
        return answer(UNKNOWN, "WPS not observed does not establish that WPS is disabled.")
    if rule == "PASS-001":
        if p in {"Open", "OWE", "WPA2-Enterprise", "WPA3-Enterprise", "RSN-Enterprise"}:
            return answer(NA, "No shared-passphrase policy in the identified mode.")
        if p not in {"WPA1", "WPA2-Personal", "WPA3-Personal", "WPA2/WPA3-Transition"}:
            return answer(UNKNOWN, "Shared-passphrase mode is not established.")
        if v.get("password_type", optional=True) == "raw_psk":
            return answer(UNKNOWN, "Raw PSK policy is not assessed by this passphrase rule.")
        unique, length, common = v.get("password_unique_nondefault"), v.get("password_min_length"), v.get("password_avoids_common")
        if unique is False:
            return answer(FAIL, "Declared passphrase policy is not unique/nondefault (project policy).", "MEDIUM")
        if (length is not None and length < 12) or common is False:
            return answer(FAIL, "Declared policy does not meet project minimum 12/avoid-common requirements; actual password was not examined.", "LOW")
        return answer(PASS, "All three declared project passphrase policy conditions are met; no actual password assessment.") if unique is True and length is not None and common is True else answer(UNKNOWN, "Declared passphrase policy is incomplete.")
    if rule == "ADMIN-001":
        if v.get("management_in_scope", optional=True) is False:
            return answer(NA, "Management interface explicitly outside the applicable target context.")
        shared, enabled = v.get("admin_shared_factory_credentials"), v.get("admin_web_enabled")
        transport = v.get("admin_transport") if enabled is True else None
        if shared is True:
            return answer(FAIL, "Shared public factory administrator credentials are reported in use.", "HIGH")
        if enabled is True and transport == "HTTP":
            return answer(FAIL, "Local web administration uses HTTP (project policy).", "LOW")
        return answer(PASS, "No shared public factory credentials and applicable local web transport condition met.") if shared is False and (enabled is False or enabled is True and transport == "HTTPS") else answer(UNKNOWN, "Administrator credential/transport policy is incomplete.")
    if rule == "ADMIN-002":
        supported, current, pending = v.get("firmware_supported"), v.get("security_updates_current"), v.get("security_update_pending")
        if supported is False or pending is True:
            return answer(FAIL, "Vendor support has ended or a security update is pending.", "MEDIUM")
        return answer(PASS, "Vendor support and current security updates are reported.") if supported is True and current is True and pending is not True else answer(UNKNOWN, "Firmware version alone does not establish security maintenance status.")
    if rule in {"ISO-001", "ISO-002"}:
        active = v.get("guest_enabled" if rule == "ISO-001" else "client_isolation_required")
        if active is False:
            return answer(NA, "Guest separation/client isolation requirement does not apply.")
        setting = v.get("guest_isolation" if rule == "ISO-001" else "client_isolation_enabled") if active is True else None
        return answer(UNKNOWN, "Isolation applicability or setting is not established.") if setting is None else answer(PASS, "Applicable isolation condition is reported enabled.") if setting else answer(FAIL, "Applicable separation/isolation condition is reported disabled.", "MEDIUM")
    if rule == "REMOTE-001":
        if v.get("wan_admin_supported", optional=True) is False:
            return answer(NA, "WAN administration explicitly unsupported.")
        enabled = v.get("wan_admin_enabled")
        if enabled is False:
            return answer(PASS, "WAN administration is reported disabled.")
        if enabled is None:
            return answer(UNKNOWN, "WAN administration status is not established; local open ports are insufficient.")
        needed, restricted = v.get("wan_admin_needed"), v.get("wan_admin_source_restricted")
        if needed is False or restricted is False:
            return answer(FAIL, "WAN administration is unnecessary or lacks source restrictions.", "MEDIUM")
        return answer(PASS, "WAN administration is reported necessary and source-restricted.") if needed is True and restricted is True else answer(UNKNOWN, "WAN administration scope is incomplete.")
    if rule == "ENT-001":
        if p in KNOWN and p not in {"WPA2-Enterprise", "WPA3-Enterprise", "RSN-Enterprise"}:
            return answer(NA, "Non-Enterprise mode.")
        method = v.get("eap_method")
        if p not in {"WPA2-Enterprise", "WPA3-Enterprise", "RSN-Enterprise"} or method not in {"EAP-TLS", "PEAP", "EAP-TTLS"}:
            return answer(UNKNOWN, "Supported TLS-based EAP/client configuration is not established.")
        validation, trust = v.get("enterprise_server_validation"), v.get("enterprise_trust_restricted")
        if validation is False or trust is False:
            return answer(FAIL, "Client EAP server validation is disabled or accepts arbitrary servers.", "HIGH")
        return answer(PASS, "Supplied client EAP validation/trust conditions met; beacon cannot establish this.") if validation is True and trust is True else answer(UNKNOWN, "Enterprise client validation evidence is incomplete.")
    raise ValueError("Unregistered rule")


def assess(snapshot: dict) -> dict:
    validate_snapshot(snapshot)
    results, missing, conflicts = [], set(), set()
    evidence_by_id = {e["evidence_id"]: e for e in snapshot["evidence"]}
    for suffix, criterion, mode, kind, group, title, recommendation, refs in RULES:
        view = EvidenceView(snapshot)
        if (mode == "A" and (snapshot["assessment_mode"] == "quick" or not snapshot["scope"]["administration"])) or (mode == "Q" and not snapshot["scope"]["configuration"]):
            status, severity, detail = OUT, None, "Outside the selected assessment mode/scope."
        else:
            status, severity, detail = _check(suffix, view)
        if kind != "requirement" or status != FAIL:
            severity = None
        missing.update(view.missing)
        conflicts.update(view.conflicts)
        used = sorted(view.used)
        provisional = any(evidence_by_id[e]["information_basis"] == "reported" and evidence_by_id[e]["verification_status"] != "verified" for e in used)
        results.append({"finding_id": identifier("finding"), "rule_id": "WIFI-" + suffix,
                        "criterion_id": criterion, "status": status, "finding_type": kind,
                        "severity": severity, "issue_group": group, "title": title,
                        "description": detail, "recommendation": recommendation,
                        "evidence_ids": used, "reference_ids": refs, "provisional": provisional,
                        "missing_fields": sorted(view.missing), "conflicting_fields": sorted(view.conflicts)})
    groups = {}
    for r in results:
        if r["severity"]:
            group = groups.setdefault(r["issue_group"], {"issue_group": r["issue_group"], "severity": r["severity"],
                                                       "rule_ids": [], "evidence_ids": [], "provisional": False})
            group["severity"] = max(group["severity"], r["severity"], key=ORDER.get)
            group["rule_ids"].append(r["rule_id"])
            group["evidence_ids"] = sorted(set(group["evidence_ids"]) | set(r["evidence_ids"]))
            group["provisional"] |= r["provisional"]
    counts = {s: 0 for s in (PASS, FAIL, UNKNOWN, NA, OUT)}
    counts.update(Counter(r["status"] for r in results))
    evaluated = counts[PASS] + counts[FAIL]
    risk = max((g["severity"] for g in groups.values()), key=ORDER.get, default=None)
    requirements_evaluated = sum(r["finding_type"] == "requirement" and r["status"] in {PASS, FAIL} for r in results)
    label = "Risk Findings Detected" if risk else "No Risk Findings Detected" if requirements_evaluated else "Insufficient Evidence" if counts[UNKNOWN] else "No Applicable Checks"
    if counts[OUT] == len(results):
        label = "Not Assessed"
    completeness = "Not Assessed" if not evaluated else "Partial" if counts[UNKNOWN] or missing or conflicts else "Complete within selected scope"
    limitations = ["Configuration assessment within supplied evidence only; not a safety certification or attack detection.",
                   "All severity assignments and the 12-character password threshold are project policy.",
                   "PASS results do not prove the network is completely secure."]
    if any((datetime.now(timezone.utc) - datetime.fromisoformat(e["observed_at"].replace("Z", "+00:00"))).total_seconds() > 86400 for e in snapshot["evidence"]):
        limitations.append("Some evidence is over 24 hours old; verify current configuration (project freshness reminder).")
    return {"assessment_id": identifier("assessment"), "assessed_at": timestamp(), "snapshot_id": snapshot["snapshot_id"],
            "criteria_version": CRITERIA_VERSION, "risk_policy_version": RISK_POLICY_VERSION,
            "schema_version": snapshot["schema_version"], "assessment_mode": snapshot["assessment_mode"],
            "configuration_risk": risk, "assessment_status": label, "completeness": completeness,
            "counts": counts, "evaluated_rules": evaluated, "rules": results, "issue_groups": list(groups.values()),
            "missing_fields": sorted(missing), "conflicting_fields": sorted(conflicts),
            "provisional": any(g["provisional"] for g in groups.values()), "limitations": limitations}
