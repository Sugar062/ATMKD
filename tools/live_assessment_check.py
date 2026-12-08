"""Assess already collected local observations; no new scan, LAN probe or API call."""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
from secure_wave.application.service import AnalyzerService
from database.edition_repository import EditionRepository
from secure_wave.domain.models import AccessPoint
from secure_wave.normalization.evidence import snapshot_for

source = json.loads((ROOT / ".local/phase3/native.json").read_text(encoding="utf-8"))
output = ROOT / ".local/live_assessment"
output.mkdir(parents=True, exist_ok=True)
service = AnalyzerService(EditionRepository(output / "live.db"))
results = []
for raw in source["access_points"]:
    ap = AccessPoint(**raw)
    result = service.assess(snapshot_for(ap))
    restored = service.repository.assessment(result["assessment_id"])
    assert restored["result"] == result
    results.append(result)
summary = {"source": "Previously collected real Native Wi-Fi observations, local only", "assessments_saved_and_reopened": len(results),
           "mode": "quick", "statuses": dict(Counter(r["assessment_status"] for r in results)),
           "risk_levels": dict(Counter(r["configuration_risk"] or "Unassigned" for r in results)),
           "scope": "Offline configuration rules and isolated SQLite; no LAN/AI calls", "identifiers_published": False}
(output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(json.dumps(summary, indent=2))
