import copy
import json
import io
import urllib.error
from unittest.mock import Mock

import pytest

from secure_wave.ai.provider import OpenAICompatible, ProviderError, ProviderSettings
from secure_wave.ai.credentials import delete_key, read_key, store_key
from secure_wave.collectors.scanner import scan_networks
from secure_wave.domain.models import ScanResult
from secure_wave.normalization.evidence import make_evidence, merge
from secure_wave.security.assessment import assess
from secure_wave.security.catalog import RULES
from tests.test_rules_v02 import evaluate, rule


@pytest.mark.parametrize("fields,status,severity", [
    ({"admin_shared_factory_credentials": True}, "FAIL", "HIGH"),
    ({"admin_shared_factory_credentials": False, "admin_web_enabled": True, "admin_transport": "HTTP"}, "FAIL", "LOW"),
    ({"admin_shared_factory_credentials": False, "admin_web_enabled": True, "admin_transport": "HTTPS"}, "PASS", None),
    ({"admin_shared_factory_credentials": False, "admin_web_enabled": False}, "PASS", None),
    ({"admin_shared_factory_credentials": False}, "UNKNOWN", None),
    ({"management_in_scope": False}, "NOT_APPLICABLE", None),
])
def test_admin_cases(fields, status, severity):
    _, result = evaluate("WPA2-Personal", mode="advanced", **fields)
    assert (rule(result, "ADMIN-001")["status"], rule(result, "ADMIN-001")["severity"]) == (status, severity)


@pytest.mark.parametrize("suffix,fields,status", [
    ("MODE-001", {"require_wpa3_only": True}, "FAIL"),
    ("MODE-001", {"require_wpa3_only": False}, "NOT_APPLICABLE"),
    ("ADMIN-002", {"security_update_pending": True}, "FAIL"),
    ("ADMIN-002", {"firmware_supported": False}, "FAIL"),
    ("ADMIN-002", {"firmware_supported": True, "security_updates_current": True}, "PASS"),
    ("ADMIN-002", {"firmware_version": "1.2.3"}, "UNKNOWN"),
    ("ISO-001", {"guest_enabled": True, "guest_isolation": False}, "FAIL"),
    ("ISO-001", {"guest_enabled": True, "guest_isolation": True}, "PASS"),
    ("ISO-001", {"guest_enabled": False}, "NOT_APPLICABLE"),
    ("ISO-002", {"client_isolation_required": True, "client_isolation_enabled": False}, "FAIL"),
    ("ISO-002", {"client_isolation_required": False}, "NOT_APPLICABLE"),
    ("REMOTE-001", {"wan_admin_enabled": False}, "PASS"),
    ("REMOTE-001", {"wan_admin_enabled": True, "wan_admin_needed": False}, "FAIL"),
    ("REMOTE-001", {"wan_admin_enabled": True, "wan_admin_needed": True, "wan_admin_source_restricted": True}, "PASS"),
])
def test_advanced_rule_conditions(suffix, fields, status):
    _, result = evaluate("WPA2-Personal", mode="advanced", **fields)
    assert rule(result, suffix)["status"] == status


@pytest.mark.parametrize("validation,trust,status", [(True, True, "PASS"), (False, True, "FAIL"), (True, False, "FAIL")])
def test_enterprise_client_policy(validation, trust, status):
    _, result = evaluate("RSN-Enterprise", mode="advanced", eap_method="EAP-TLS", enterprise_server_validation=validation, enterprise_trust_restricted=trust)
    assert rule(result, "ENT-001")["status"] == status
    assert rule(result, "PMF-002")["status"] == "UNKNOWN"


def test_unknown_is_not_low_and_conflict_not_overwritten():
    snapshot, _ = evaluate("WPA3-Personal", pmf_capable=True, pmf_required=True)
    snapshot = merge(snapshot, [make_evidence(snapshot["target"]["target_id"], "pmf_required", False)])
    result = assess(snapshot)
    assert rule(result, "PMF-001")["status"] == "UNKNOWN"
    assert "pmf_required" in result["conflicting_fields"]
    assert result["configuration_risk"] is None
    assert result["completeness"] == "Partial"


def test_observation_only_does_not_establish_assessable_security():
    _, result = evaluate(wps_advertised=True)
    assert result["assessment_status"] == "Insufficient Evidence"


def test_fallback_missing_tools_and_cancel(monkeypatch):
    monkeypatch.setattr("secure_wave.collectors.scanner.platform.system", lambda: "Windows")
    monkeypatch.setattr("secure_wave.collectors.scanner.scan_native", Mock(side_effect=OSError("unsupported adapter")))
    monkeypatch.setattr("secure_wave.collectors.scanner.scan_netsh", Mock(return_value=ScanResult(source_tool="Netsh")))
    assert scan_networks().source_tool == "Netsh"
    assert "unsupported adapter" in scan_networks().warnings[0]
    monkeypatch.setattr("secure_wave.collectors.scanner.scan_netsh", Mock(side_effect=FileNotFoundError("missing")))
    assert scan_networks().source_tool == "unavailable"


def test_session_credentials_only(monkeypatch):
    # No real Windows Credential Manager mutation in unit tests.
    monkeypatch.setattr("secure_wave.ai.credentials.os.name", "posix")
    assert store_key("synthetic-test", "not-a-real-key", persist=False) == "Session only"
    assert read_key("synthetic-test") == "not-a-real-key"
    delete_key("synthetic-test")
    assert read_key("synthetic-test") is None


def test_quota_not_retried_and_server_retry_bounded():
    error = urllib.error.HTTPError("https://example.test", 429, "quota", {}, io.BytesIO(b'{"code":"insufficient_quota"}'))
    transport = Mock(side_effect=error)
    client = OpenAICompatible(ProviderSettings(model="synthetic", retries=1), "not-real", transport)
    with pytest.raises(ProviderError, match="Quota"):
        client.test_connection()
    assert transport.call_count == 1


def test_rule_source_ids_exist():
    from pathlib import Path
    references = json.loads((Path(__file__).parents[1] / "docs/research/reference_catalog.json").read_text(encoding="utf-8"))
    valid = {r["id"] for r in references}
    assert {source for r in RULES for source in r[-1]} <= valid
