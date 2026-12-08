import json

import pytest

from core.edition_reports import export_report, report_text
from tests.test_rules_v02 import evaluate


def bundle():
    snapshot, result = evaluate("WEP", cipher_summary="WEP")
    snapshot["target"]["ssid_display"] = "=HYPERLINK(<untrusted>)"
    return {"snapshot": snapshot, "result": result, "ai_analyses": []}


def test_exports_preserve_snapshot_escape_markup_and_no_keys(tmp_path):
    b = bundle()
    text = report_text(b)
    assert "not a safety certification" in text and "Rule-based findings" in text
    for suffix in (".csv", ".json", ".pdf"):
        path = tmp_path / ("assessment" + suffix)
        export_report(b, str(path))
        assert path.stat().st_size > 100
    assert json.loads((tmp_path / "assessment.json").read_text(encoding="utf-8")) == b
    assert (tmp_path / "assessment.pdf").read_bytes().startswith(b"%PDF")


def test_export_failure_leaves_destination_unchanged(tmp_path, monkeypatch):
    path = tmp_path / "assessment.json"
    path.write_text("prior export", encoding="utf-8")
    def fail(*args):
        raise OSError("Synthetic disk failure")
    monkeypatch.setattr("core.edition_reports.os.replace", fail)
    with pytest.raises(OSError):
        export_report(bundle(), str(path))
    assert path.read_text() == "prior export"
    assert list(tmp_path.iterdir()) == [path]
