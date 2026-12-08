"""Additive migration and immutable JSON snapshots alongside upstream tables."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from secure_wave.domain.models import identifier, timestamp
from secure_wave.normalization.evidence import validate_snapshot

MIGRATION = """
CREATE TABLE IF NOT EXISTS ai_schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ai_scan_sessions(scan_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, result_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ai_assessments(
 assessment_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, bssid TEXT, ssid TEXT,
 mode TEXT NOT NULL CHECK(mode IN ('quick','advanced')),
 risk TEXT CHECK(risk IN ('LOW','MEDIUM','HIGH') OR risk IS NULL),
 snapshot_json TEXT NOT NULL, result_json TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ai_assessments_target_time ON ai_assessments(bssid,created_at);
CREATE TABLE IF NOT EXISTS ai_explanations(
 analysis_id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL REFERENCES ai_assessments(assessment_id) ON DELETE CASCADE,
 created_at TEXT NOT NULL, analysis_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ai_settings(name TEXT PRIMARY KEY, value_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ai_device_inventories(
 inventory_id TEXT PRIMARY KEY, bssid TEXT NOT NULL, created_at TEXT NOT NULL, inventory_json TEXT NOT NULL);
"""


class EditionRepository:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as conn:
            migrated = conn.execute("SELECT 1 FROM sqlite_master WHERE name='ai_schema_migrations'").fetchone()
            if not migrated and self.path.exists() and self.path.stat().st_size:
                backup = self.path.with_name(self.path.stem + ".before-ai-edition.db")
                if not backup.exists():
                    with sqlite3.connect(backup) as dest:
                        conn.backup(dest)
            conn.executescript("BEGIN IMMEDIATE;\n" + MIGRATION)
            conn.execute("INSERT OR IGNORE INTO ai_schema_migrations VALUES(1,?)", (timestamp(),))

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def save_scan(self, result: dict) -> str:
        with self.connection() as conn:
            conn.execute("INSERT OR IGNORE INTO ai_scan_sessions VALUES(?,?,?)",
                         (result["scan_id"], result["observed_at"], json.dumps(result)))
        return result["scan_id"]

    def scans(self, limit=100) -> list[dict]:
        with self.connection() as conn:
            return [json.loads(r[0]) for r in conn.execute("SELECT result_json FROM ai_scan_sessions ORDER BY created_at DESC LIMIT ?", (limit,))]

    def save_assessment(self, snapshot: dict, result: dict) -> str:
        validate_snapshot(snapshot)
        if result["snapshot_id"] != snapshot["snapshot_id"]:
            raise ValueError("Assessment and snapshot IDs do not match")
        from secure_wave.security.catalog import RULES
        ids = {e["evidence_id"] for e in snapshot["evidence"]}
        expected = {"WIFI-" + r[0] for r in RULES}
        if {r["rule_id"] for r in result["rules"]} != expected or len(result["rules"]) != 18:
            raise ValueError("Assessment must contain the approved 18 rule IDs")
        if any(not set(r["evidence_ids"]) <= ids for r in result["rules"]):
            raise ValueError("Assessment references evidence outside its snapshot")
        data = (result["assessment_id"], result["assessed_at"], snapshot["target"]["bssid"], snapshot["target"]["ssid_display"],
                snapshot["assessment_mode"], result["configuration_risk"], json.dumps(snapshot), json.dumps(result))
        with self.connection() as conn:
            # Repeated Save is idempotent, but cannot replace historical data.
            existing = conn.execute("SELECT snapshot_json,result_json FROM ai_assessments WHERE assessment_id=?", (result["assessment_id"],)).fetchone()
            if existing:
                if existing[0] != data[6] or existing[1] != data[7]:
                    raise ValueError("Saved assessments are immutable; run a new assessment")
            else:
                conn.execute("INSERT INTO ai_assessments VALUES(?,?,?,?,?,?,?,?)", data)
        return result["assessment_id"]

    def assessments(self, query="", limit=200) -> list[dict]:
        with self.connection() as conn:
            rows = conn.execute("SELECT assessment_id,created_at,bssid,ssid,mode,risk,result_json FROM ai_assessments WHERE COALESCE(ssid,'') LIKE ? OR COALESCE(bssid,'') LIKE ? ORDER BY created_at DESC LIMIT ?", ("%" + query + "%", "%" + query + "%", limit)).fetchall()
            results=[]
            from secure_wave.application.presentation import overall_result, ai_status
            for row in rows:
                item=dict(row)
                result=json.loads(item.pop("result_json"))
                ai=conn.execute("SELECT analysis_json FROM ai_explanations WHERE assessment_id=? ORDER BY created_at DESC LIMIT 1", (item["assessment_id"],)).fetchone()
                item.update(overall_result=overall_result(result), completeness=result["completeness"],
                            ai_status=ai_status({"ai_analyses":[json.loads(ai[0])] if ai else []}),
                            issue_count=len(result["issue_groups"]))
                results.append(item)
            return results

    def dashboard_stats(self):
        with self.connection() as conn:
            count=conn.execute("SELECT count(*) FROM ai_assessments").fetchone()[0]
            raw=conn.execute("SELECT result_json FROM ai_assessments").fetchall()
            return {"total":count,"issue_groups":sum(len(json.loads(r[0])["issue_groups"]) for r in raw),
                    "needs_information":sum(json.loads(r[0])["completeness"] != "Complete within selected scope" for r in raw)}

    def assessment(self, assessment_id: str) -> dict:
        with self.connection() as conn:
            row = conn.execute("SELECT snapshot_json,result_json FROM ai_assessments WHERE assessment_id=?", (assessment_id,)).fetchone()
            if row is None:
                raise KeyError("Assessment does not exist")
            ai = [json.loads(r[0]) for r in conn.execute("SELECT analysis_json FROM ai_explanations WHERE assessment_id=? ORDER BY created_at", (assessment_id,))]
            snapshot, result = json.loads(row[0]), json.loads(row[1])
            validate_snapshot(snapshot)
            if result["snapshot_id"] != snapshot["snapshot_id"]:
                raise ValueError("Saved snapshot/result integrity mismatch")
            return {"snapshot": snapshot, "result": result, "ai_analyses": ai}

    def save_ai(self, assessment_id: str, analysis: dict):
        with self.connection() as conn:
            conn.execute("INSERT INTO ai_explanations VALUES(?,?,?,?)",
                         (identifier("ai"), assessment_id, timestamp(), json.dumps(analysis)))

    def delete_assessment(self, assessment_id: str):
        with self.connection() as conn:
            conn.execute("DELETE FROM ai_assessments WHERE assessment_id=?", (assessment_id,))

    def save_settings(self, settings: dict):
        from secure_wave.ai.provider import ProviderSettings
        # An explicit dataclass allowlist prevents API keys in the settings table.
        config = ProviderSettings(**settings)
        config.validate()
        with self.connection() as conn:
            conn.execute("INSERT OR REPLACE INTO ai_settings VALUES('provider',?)", (json.dumps(settings),))

    def provider_settings(self) -> dict | None:
        with self.connection() as conn:
            row = conn.execute("SELECT value_json FROM ai_settings WHERE name='provider'").fetchone()
            return json.loads(row[0]) if row else None

    def reset_provider_settings(self):
        with self.connection() as conn:
            conn.execute("DELETE FROM ai_settings WHERE name='provider'")

    def save_inventory(self, bssid: str, devices: list[dict]) -> str:
        ident = identifier("inventory")
        with self.connection() as conn:
            conn.execute("INSERT INTO ai_device_inventories VALUES(?,?,?,?)", (ident, bssid, timestamp(), json.dumps(devices)))
        return ident

    def inventories(self, bssid: str) -> list[dict]:
        with self.connection() as conn:
            return [{"inventory_id": r[0], "created_at": r[1], "devices": json.loads(r[2])}
                    for r in conn.execute("SELECT inventory_id,created_at,inventory_json FROM ai_device_inventories WHERE bssid=? ORDER BY created_at DESC", (bssid,))]


def compare_assessments(before: dict, after: dict) -> dict:
    a, b = before["snapshot"]["target"], after["snapshot"]["target"]
    if a["bssid"] != b["bssid"] or (not a["bssid"] and a["target_id"] != b["target_id"]):
        raise ValueError("Compare assessments for the same target BSSID")
    previous = {r["rule_id"]: r for r in before["result"]["rules"]}
    changes = []
    for r in after["result"]["rules"]:
        old = previous.get(r["rule_id"])
        if old and (old["status"], old["severity"]) != (r["status"], r["severity"]):
            changes.append({"rule_id": r["rule_id"], "before": old["status"], "after": r["status"], "before_severity": old["severity"], "after_severity": r["severity"]})
    return {"before_risk": before["result"]["configuration_risk"], "after_risk": after["result"]["configuration_risk"],
            "changes": changes, "limitation": "Interpret differences with mode, evidence coverage and policy versions; no historic reassessment was performed."}
