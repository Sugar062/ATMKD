"""Plain-English view models shared by GUI and reports; never changes rule logic."""
from __future__ import annotations

from datetime import datetime
import re

LABELS = {
 "protocol": "Wi-Fi security mode", "pairwise_ciphers": "Device-to-router encryption", "group_cipher": "Shared/broadcast encryption",
 "akm_suites": "Authentication methods", "cipher_suites_complete": "Complete encryption details", "cipher_summary": "Encryption summary",
 "pmf_capable": "Management frame protection support", "pmf_required": "Management frame protection requirement",
 "wps_advertised": "WPS advertised", "wps_supported": "Router supports WPS", "wps_pin_enabled": "WPS PIN-based setup enabled",
 "require_wpa3_only": "Your policy requires WPA3-only", "password_type": "Wi-Fi credential type",
 "password_unique_nondefault": "Unique, non-default Wi-Fi passphrase", "password_min_length": "Declared minimum passphrase length",
 "password_avoids_common": "Policy avoids common words and patterns", "management_in_scope": "Router management applies to this assessment",
 "admin_shared_factory_credentials": "Shared public factory admin credentials in use", "admin_web_enabled": "Local web administration enabled",
 "admin_transport": "Local web administration connection", "router_model": "Router model", "firmware_version": "Firmware version",
 "firmware_status_source": "Firmware status source", "firmware_supported": "Router still receives vendor support",
 "security_updates_current": "Security updates are current", "security_update_pending": "A security update is pending",
 "guest_enabled": "Guest network enabled", "guest_isolation": "Guest network separated from private network",
 "client_isolation_required": "Your usage requires device isolation", "client_isolation_enabled": "Device isolation enabled",
 "wan_admin_supported": "Router supports remote internet administration", "wan_admin_enabled": "Remote internet administration enabled",
 "wan_admin_needed": "Remote administration is necessary", "wan_admin_source_restricted": "Remote access limited to approved sources",
 "eap_method": "Enterprise authentication method", "enterprise_server_validation": "Client checks authentication server certificate",
 "enterprise_trust_restricted": "Client limits trusted authentication servers"}
RULE_NAMES = dict(zip(
 ["OPEN-001","OWE-001","PROT-001","PROT-002","ENC-001","ENC-002","MODE-001","PMF-001","PMF-002","WPS-001","WPS-002","PASS-001","ADMIN-001","ADMIN-002","ISO-001","ISO-002","REMOTE-001","ENT-001"],
 ["Wireless link encryption","Enhanced Open (OWE)","Outdated WEP security","Outdated WPA security","Data encryption","Modern encryption details","WPA3-only requirement","Required management frame protection","Management frame protection","WPS PIN-based setup","WPS settings review","Wi-Fi password policy","Router administration","Router security updates","Guest network separation","Isolation between devices","Remote router management","Enterprise server authentication"]))
WHY = {
 "unencrypted_link":"Without wireless link encryption, the Wi-Fi link does not provide confidentiality. Application encryption remains a separate protection.",
 "legacy_link":"WEP, original WPA and TKIP provide outdated wireless protection. Several checks may describe the same legacy configuration; it is counted once.",
 "required_pmf":"Management frame protection is a requirement of this identified mode. Its absence weakens the intended configuration.",
 "wifi_password_policy":"A weak or reused passphrase policy can make shared access easier to misuse. The actual password was not collected or tested.",
 "administrator_access":"Router administration controls network configuration. Shared factory credentials or unencrypted administration should be corrected.",
 "wps_pin":"PIN-based setup can introduce additional exposure. An advertised WPS feature alone does not prove this setting is enabled.",
 "security_maintenance":"Unsupported software or pending security updates can leave known issues unaddressed; the application has not exploited or verified a vulnerability."}
ORDER = {"HIGH":3,"MEDIUM":2,"LOW":1}


def field_label(name):
    return LABELS.get(name, name.replace("_", " ").capitalize())


def rule_name(rule):
    return RULE_NAMES.get(rule["rule_id"].removeprefix("WIFI-"), rule["title"])


def local_time(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone().strftime("%d %b %Y, %H:%M:%S")
    except (ValueError, AttributeError):
        return str(value or "Not available")


def value_text(value):
    if value is None:
        return "Unknown / not observed"
    if type(value) is bool:
        return "Yes" if value else "No"
    if isinstance(value, list):
        return ", ".join(map(str, value)) or "Not available"
    return str(value)


def overall_result(result):
    if result.get("configuration_risk"):
        return result["configuration_risk"].title() + " Risk"
    if result.get("assessment_status") == "No Risk Findings Detected":
        return "No Risk Findings Detected" if result["completeness"] == "Complete within selected scope" else "No Risk Findings Detected in Available Data"
    return result.get("assessment_status", "Not Assessed")


def ai_status(bundle):
    records = bundle.get("ai_analyses", [])
    if not records:
        return "Skipped"
    status = records[-1].get("status", "unavailable")
    return {"validated_structure":"Available (advisory)","failed":"Unavailable", "unavailable":"Unavailable", "skipped":"Skipped"}.get(status,status.title())


def _plain_ai(text):
    return re.sub(r"\b(?:WIFI-[A-Z]+-\d{3}|ev-[A-Za-z0-9_-]+)\b", "[technical reference]", text)


def overview(bundle):
    snapshot, result = bundle["snapshot"], bundle["result"]
    strengths, risks, improvements, reviews, actions = [], [], [], [], []
    by_id = {r["rule_id"]:r for r in result["rules"]}
    for group in sorted(result["issue_groups"], key=lambda g:ORDER[g["severity"]], reverse=True):
        rules = [by_id[i] for i in group["rule_ids"]]
        issue = {"title": rule_name(rules[0]), "severity":group["severity"],
            "detected":" ".join(dict.fromkeys(r["description"] for r in rules)),
            "why":WHY.get(group["issue_group"], "This configuration does not meet an applicable security requirement or the declared project/network policy."),
            "action":" ".join(dict.fromkeys(r["recommendation"] for r in rules)),
            "basis":"Based partly on unverified reported settings" if group.get("provisional") else "Based on supplied evidence"}
        risks.append(issue)
        actions.append(group["severity"].title()+" priority: "+issue["action"])
    for rule in result["rules"]:
        if rule["status"] != "PASS":
            continue
        if rule["finding_type"] == "requirement":
            # Negative legacy checks are technical corroboration, not headline strengths.
            if rule["rule_id"] not in {"WIFI-PROT-001","WIFI-PROT-002"}:
                strengths.append({"title":rule_name(rule), "text":rule["description"]})
        elif rule["finding_type"] == "hardening":
            if "no additional" not in rule["description"].lower():
                from secure_wave.normalization.evidence import EvidenceView
                capable=EvidenceView(snapshot).get("pmf_capable",optional=True)
                plain="Protected Management Frames are not enabled in this WPA2 configuration. Consider enabling the feature if your router and devices support it." if capable is False else "Protected Management Frames are supported but not required in this WPA2 configuration. Consider requiring protection if all devices are compatible."
                improvements.append({"title":rule_name(rule)+" - Improvement Recommended", "text":plain, "action":"This is an optional hardening recommendation, not a WPA2 security-rule failure."})
        else:
            reviews.append({"title":rule_name(rule)+" - Settings Require Review" if rule["rule_id"] == "WIFI-WPS-002" else rule_name(rule)+" - Observation",
                            "text":"WPS information is advertised by the access point. The application cannot determine from this advertisement whether PIN-based setup is enabled." if rule["rule_id"]=="WIFI-WPS-002" else rule["description"], "action":rule["recommendation"]})
    for item in improvements:
        actions.append("Improvement: "+item["action"])
    missing = [field_label(f) for f in result["missing_fields"]]
    if missing:
        actions.append("Verify the missing information before treating this as a complete configuration review.")
    ai_lines = []
    for record in bundle.get("ai_analyses", []):
        if record.get("status") == "validated_structure":
            e = record["explanation"]
            ai_lines = [_plain_ai(e["summary"])]
            for key,label in (("configuration_analysis","Context"),("positive_findings","Strength"),("risk_findings","Risk explanation"),("security_improvements","Improvement"),("recommendations","Recommended action"),("missing_information","Information needed"),("assessment_limitations","Limitation")):
                ai_lines.extend(label+": "+_plain_ai(x["text"]) for x in e.get(key, []))
    return {"network":snapshot["target"]["ssid_display"] or "Hidden / manual network", "bssid":snapshot["target"]["bssid"],
        "mode":snapshot["assessment_mode"].title()+" Assessment", "result":overall_result(result), "completeness":result["completeness"],
        "strengths":strengths, "risks":risks, "improvements":improvements, "observations":reviews,
        "missing":missing, "conflicts":[field_label(f) for f in result["conflicting_fields"]], "actions":actions,
        "ai_status":ai_status(bundle), "ai_text":ai_lines, "limitations":result["limitations"],
        "partial_warning":"Some applicable settings could not be checked. Additional risks may exist in missing or conflicting information." if result["completeness"] != "Complete within selected scope" else "Complete only within the selected assessment scope; this is not a safety certification."}


def comparison(before, after):
    a,b=before["snapshot"],after["snapshot"]
    if a["target"]["bssid"] != b["target"]["bssid"] or (not a["target"]["bssid"] and a["target"]["target_id"] != b["target"]["target_id"]):
        raise ValueError("Select two assessments for the same target BSSID.")
    compatible = a["scope"] == b["scope"] and a["assessment_mode"] == b["assessment_mode"] and before["result"]["risk_policy_version"] == after["result"]["risk_policy_version"] and before["result"]["criteria_version"] == after["result"]["criteria_version"]
    old={r["rule_id"]:r for r in before["result"]["rules"]}
    rows=[]
    for r in after["result"]["rules"]:
        previous=old[r["rule_id"]]
        x,y=previous["status"],r["status"]
        if x == y and previous["severity"] == r["severity"]:
            change="Unchanged Findings"
        elif "NOT_ASSESSED" in {x,y}:
            change="Scope Change"
        elif y == "UNKNOWN":
            change="Missing Information"
        elif x == "UNKNOWN":
            change="Additional Information" if y != "FAIL" else "Newly Detected Risks (new evidence)"
        elif y == "FAIL":
            change="Newly Detected Risks"
        elif x == "FAIL" and y == "PASS":
            change="Resolved Risks"
        else:
            change="Configuration Changes"
        rows.append({"rule_id":r["rule_id"], "check":rule_name(r), "previous":x.replace("_"," "), "current":y.replace("_"," "), "change":change})
    # Configuration may change even when the same rule status is retained.
    from secure_wave.normalization.evidence import EvidenceView
    av,bv=EvidenceView(a),EvidenceView(b)
    fields={e["field_name"] for e in a["evidence"]+b["evidence"]}
    for name in sorted(fields):
        previous,current=av.get(name,optional=True),bv.get(name,optional=True)
        if previous==current:continue
        change="Additional Information" if previous is None else "Missing Information" if current is None else "Configuration Changes"
        rows.append({"rule_id":None,"check":field_label(name),"previous":value_text(previous),"current":value_text(current),"change":change})
    return {"compatible_risk_summary":compatible,"rows":rows,
        "limitation":"Risk summaries are comparable within matching target, scope and policy versions; evidence coverage may still differ." if compatible else "Scope/mode or policy versions differ. Do not interpret a direct risk-level change as a measured security change.",
        "previous":overall_result(before["result"]),"current":overall_result(after["result"])}
