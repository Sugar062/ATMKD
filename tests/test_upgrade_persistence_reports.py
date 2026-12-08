"""Saved history, safe exports and source-preserving refactor regressions."""
import copy
import json
from pathlib import Path

from database.edition_repository import EditionRepository
from core.edition_reports import export_report,report_text,report_sections
from tests.test_rules_v02 import evaluate


def test_restart_and_ai_status_do_not_duplicate_assessment(tmp_path):
    path=tmp_path/"history.db";repo=EditionRepository(path)
    s,r=evaluate("Open",cipher_summary="NONE");repo.save_assessment(s,r)
    repo.save_ai(r["assessment_id"],{"status":"skipped","reason":"User chose offline"})
    restarted=EditionRepository(path)
    assert len(restarted.assessments())==1
    assert restarted.assessment(r["assessment_id"])["result"]==r
    assert restarted.assessments()[0]["ai_status"]=="Skipped"


def test_friendly_report_before_technical_appendix_and_no_secrets(tmp_path):
    s,r=evaluate("WPA2-Personal",pmf_capable=False,pmf_required=False,wps_advertised=True)
    bundle={"snapshot":s,"result":r,"ai_analyses":[],"api_key":"synthetic-secret"}
    text=report_text(bundle)
    assert text.index("Executive Summary")<text.index("Technical Appendix")<text.index("WIFI-OPEN-001")
    assert "WPS" in text and "not a safety certification" in text
    output=tmp_path/"safe.json";export_report(bundle,str(output))
    assert "synthetic-secret" not in output.read_text()
    assert "Improvement Recommended" in text
    assert "Risk: LOW" not in text


def test_every_rule_has_plain_english_name_and_no_rule_change():
    from secure_wave.application.presentation import RULE_NAMES
    from secure_wave.security.catalog import RULES
    assert set(RULE_NAMES)=={r[0] for r in RULES}
    assert len(RULES)==18 and sum(r[2]=="Q" for r in RULES)==9
