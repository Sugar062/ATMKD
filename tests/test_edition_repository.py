import copy
import sqlite3

import pytest

from secure_wave.application.service import AnalyzerService
from database.edition_repository import EditionRepository, compare_assessments
from tests.test_rules_v02 import evaluate


def test_additive_migration_backup_immutable_snapshots(tmp_path):
    path = tmp_path / "existing.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE user_data(value TEXT)")
        conn.execute("INSERT INTO user_data VALUES('retain me')")
    repo = EditionRepository(path)
    EditionRepository(path)
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT value FROM user_data").fetchone()[0] == "retain me"
        assert conn.execute("SELECT count(*) FROM ai_schema_migrations").fetchone()[0] == 1
    assert path.with_name("existing.before-ai-edition.db").exists()
    snapshot, result = evaluate("Open", cipher_summary="NONE")
    repo.save_assessment(snapshot, result)
    repo.save_assessment(snapshot, result)
    changed = copy.deepcopy(result)
    changed["configuration_risk"] = "LOW"
    with pytest.raises(ValueError):
        repo.save_assessment(snapshot, changed)
    loaded = repo.assessment(result["assessment_id"])
    assert loaded["snapshot"] == snapshot and loaded["result"] == result
    repo.save_ai(result["assessment_id"], {"status": "failed"})
    assert len(repo.assessment(result["assessment_id"])["ai_analyses"]) == 1
    repo.delete_assessment(result["assessment_id"])
    with repo.connection() as conn:
        assert conn.execute("SELECT count(*) FROM ai_explanations").fetchone()[0] == 0


def test_offline_assessment_persists_without_ai(tmp_path):
    service = AnalyzerService(EditionRepository(tmp_path / "isolated.db"))
    snapshot, expected = evaluate("WEP", cipher_summary="WEP")
    result = service.assess(snapshot)
    assert result["configuration_risk"] == "HIGH"
    assert service.repository.assessment(result["assessment_id"])["result"] == result
    with pytest.raises(ValueError, match="API key"):
        service.analyze_ai(snapshot, result, "not-confirmed")
    assert len(service.repository.assessments()) == 1


def test_compare_and_settings_reject_keys(tmp_path):
    repo = EditionRepository(tmp_path / "isolated.db")
    s1, r1 = evaluate("WEP", cipher_summary="WEP")
    s2, r2 = evaluate("OWE")
    delta = compare_assessments({"snapshot": s1, "result": r1}, {"snapshot": s2, "result": r2})
    assert delta["before_risk"] == "HIGH" and delta["after_risk"] is None and delta["changes"]
    with pytest.raises(TypeError):
        repo.save_settings({"model": "synthetic", "api_key": "never-store"})


def test_save_rejects_invented_evidence(tmp_path):
    repo = EditionRepository(tmp_path / "isolated.db")
    snapshot, result = evaluate("Open", cipher_summary="NONE")
    result["rules"][0]["evidence_ids"].append("ev-invented")
    with pytest.raises(ValueError, match="outside"):
        repo.save_assessment(snapshot, result)
