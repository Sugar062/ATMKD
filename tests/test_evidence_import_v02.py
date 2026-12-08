import json

import pytest

from secure_wave.domain.models import AccessPoint, timestamp
from secure_wave.importers.metadata import preview_file, import_evidence
from secure_wave.normalization.evidence import EvidenceView, make_evidence, merge, resolve_field, snapshot_for, validate_snapshot


def target(mode="advanced"):
    return snapshot_for(AccessPoint("Synthetic Lab", "00:11:22:33:44:55", "test", "Synthetic fixture",
                                    security={"protocol": "WPA2-Personal"}), mode)


def test_missing_false_and_conflict_resolution():
    s = target()
    t = s["target"]["target_id"]
    a = make_evidence(t, "pmf_capable", False)
    b = make_evidence(t, "pmf_capable", True, source="manually_provided", basis="reported")
    s = merge(s, [a])
    assert EvidenceView(s).get("pmf_capable") is False
    s = merge(s, [b])
    view = EvidenceView(s)
    assert view.get("pmf_capable") is None and "pmf_capable" in view.conflicts
    s = resolve_field(s, "pmf_capable", [b["evidence_id"]], "Checked router configuration")
    assert EvidenceView(s).get("pmf_capable") is True and len(s["evidence"]) == 3


@pytest.mark.parametrize("name,value", [("password", "secret"), ("pmf_required", 0), ("password_min_length", True), ("password_min_length", -1)])
def test_reject_invalid_or_secret(name, value):
    with pytest.raises(ValueError):
        make_evidence("target", name, value)


@pytest.mark.parametrize("suffix,body", [(".json", "{}"), (".json", "invalid"), (".csv", "wrong,password\nx,secret"), (".pcap", "not capture")])
def test_invalid_import(tmp_path, suffix, body):
    path = tmp_path / ("invalid" + suffix)
    path.write_text(body)
    with pytest.raises((ValueError, RuntimeError)):
        preview_file(str(path))


def test_import_target_timestamp_preview_and_basis(tmp_path):
    s = target()
    rows = [{"bssid": s["target"]["bssid"], "field_name": "admin_shared_factory_credentials", "value": True,
             "observed_at": timestamp(), "information_basis": "reported"}]
    path = tmp_path / "metadata.json"
    path.write_text(json.dumps(rows))
    preview = preview_file(str(path))
    with pytest.raises(PermissionError):
        import_evidence(preview, s, confirmed=False)
    merged = merge(s, import_evidence(preview, s, confirmed=True))
    assert EvidenceView(merged).get("admin_shared_factory_credentials") is True
    assert merged["evidence"][-1]["verification_status"] == "unverified"
    rows[0]["bssid"] = "AA:BB:CC:DD:EE:FF"
    with pytest.raises(ValueError):
        import_evidence(rows, s, confirmed=True)


def test_semantic_target_ids_and_quick_source():
    s = target("quick")
    e = make_evidence("other-target", "pmf_required", True)
    with pytest.raises(ValueError):
        merge(s, [e])
    e["target_id"] = s["target"]["target_id"]
    e["source_type"] = "manually_provided"
    with pytest.raises(Exception):
        merge(s, [e])
