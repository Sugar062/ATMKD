"""Expected outcomes come from the approved catalog, not engine-generated oracles."""
import pytest

from secure_wave.domain.models import AccessPoint
from secure_wave.normalization.evidence import make_evidence, merge, snapshot_for
from secure_wave.security.assessment import assess
from secure_wave.security.catalog import CRITERIA, RULES


def evaluate(protocol=None, mode="quick", **fields):
    if protocol is not None:
        fields["protocol"] = protocol
    s = snapshot_for(AccessPoint("Synthetic Lab", "00:11:22:33:44:55", "test", "Synthetic fixture"), mode)
    s["synthetic"] = True
    s = merge(s, [make_evidence(s["target"]["target_id"], k, v) for k, v in fields.items()])
    return s, assess(s)


def rule(result, suffix):
    return next(r for r in result["rules"] if r["rule_id"] == "WIFI-" + suffix)


@pytest.mark.parametrize("protocol,fields,expected", [
    ("Open", {"cipher_summary": "NONE"}, "HIGH"),
    ("WEP", {"cipher_summary": "WEP"}, "HIGH"),
    ("WPA1", {"cipher_summary": "TKIP"}, "HIGH"),
    ("OWE", {}, None),
    ("WPA2-Personal", {"pairwise_ciphers": ["CCMP"], "group_cipher": "CCMP", "cipher_suites_complete": True}, None),
    (None, {}, None),
])
def test_prioritized_protocol_cases(protocol, fields, expected):
    _, result = evaluate(protocol, **fields)
    assert result["configuration_risk"] == expected
    if protocol is None:
        assert result["assessment_status"] == "Insufficient Evidence"
    elif expected is None:
        assert result["assessment_status"] == "No Risk Findings Detected"


def test_dedup_and_no_score():
    _, result = evaluate("WEP", cipher_summary="WEP")
    assert len(result["issue_groups"]) == 1
    assert set(result["issue_groups"][0]["rule_ids"]) == {"WIFI-PROT-001", "WIFI-ENC-001"}
    assert rule(result, "ENC-002")["status"] == "NOT_APPLICABLE"
    assert "score" not in result


@pytest.mark.parametrize("protocol,capable,required,expected", [
    ("WPA3-Personal", True, True, "PASS"), ("WPA3-Personal", True, False, "FAIL"),
    ("WPA2/WPA3-Transition", True, False, "PASS"), ("WPA2/WPA3-Transition", False, False, "FAIL"),
    ("WPA2/WPA3-Transition", True, True, "UNKNOWN"), ("WPA3-Personal", False, True, "UNKNOWN"),
])
def test_pmf_modes(protocol, capable, required, expected):
    _, result = evaluate(protocol, pmf_capable=capable, pmf_required=required)
    assert rule(result, "PMF-001")["status"] == expected


@pytest.mark.parametrize("capable,required", [(False, False), (True, False), (True, True)])
def test_wpa2_hardening_no_risk(capable, required):
    _, result = evaluate("WPA2-Personal", pmf_capable=capable, pmf_required=required)
    r = rule(result, "PMF-002")
    assert r["status"] == "PASS" and r["severity"] is None
    assert result["configuration_risk"] is None


@pytest.mark.parametrize("pin,expected", [(True, "FAIL"), (False, "PASS"), (None, "UNKNOWN")])
def test_wps_observation_not_pin(pin, expected):
    fields = {"wps_advertised": True}
    if pin is not None:
        fields["wps_pin_enabled"] = pin
    _, result = evaluate("WPA2-Personal", mode="advanced", **fields)
    assert rule(result, "WPS-002")["severity"] is None
    assert rule(result, "WPS-001")["status"] == expected


@pytest.mark.parametrize("unique,length,common,status,severity", [(False, 12, True, "FAIL", "MEDIUM"),
    (True, 8, True, "FAIL", "LOW"), (True, 12, False, "FAIL", "LOW"), (True, 12, True, "PASS", None)])
def test_declared_password_policy(unique, length, common, status, severity):
    _, result = evaluate("WPA2-Personal", mode="advanced", password_unique_nondefault=unique,
                         password_min_length=length, password_avoids_common=common)
    assert (rule(result, "PASS-001")["status"], rule(result, "PASS-001")["severity"]) == (status, severity)


def test_independent_failure_survives_conflict():
    s, _ = evaluate("WPA2-Personal", mode="advanced", cipher_summary="TKIP", pmf_capable=True, pmf_required=False)
    s = merge(s, [make_evidence(s["target"]["target_id"], "pmf_capable", False),
                  make_evidence(s["target"]["target_id"], "admin_shared_factory_credentials", True, source="manually_provided", basis="reported")])
    result = assess(s)
    assert result["configuration_risk"] == "HIGH" and result["provisional"]
    assert rule(result, "ADMIN-001")["status"] == "FAIL"
    assert rule(result, "PMF-002")["status"] == "UNKNOWN"
    assert "pmf_capable" in result["conflicting_fields"]


def test_9_quick_and_18_advanced_missing_admin_not_blocking():
    assert len(CRITERIA) == 12 and len(RULES) == 18
    _, quick = evaluate("OWE")
    assert quick["counts"]["NOT_ASSESSED"] == 9
    _, advanced = evaluate("OWE", mode="advanced")
    assert advanced["counts"]["NOT_ASSESSED"] == 0
    assert rule(advanced, "ADMIN-001")["status"] == "UNKNOWN"
    assert advanced["configuration_risk"] is None


def test_explicit_advanced_scope_exclusion_is_not_unknown():
    snapshot, _ = evaluate("OWE", mode="advanced", admin_shared_factory_credentials=True)
    snapshot["scope"]["administration"] = False
    result = assess(snapshot)
    assert result["counts"]["NOT_ASSESSED"] == 9
    assert result["configuration_risk"] is None
    snapshot["scope"]["configuration"] = False
    result = assess(snapshot)
    assert result["assessment_status"] == "Not Assessed"
