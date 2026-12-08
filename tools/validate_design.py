"""Validate draft schema examples, local documentation links and catalog IDs.

This is design verification, not a Security Rules Engine test or approval.
"""
from __future__ import annotations

import copy
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    schema = json.loads((ROOT / "docs/developer/design/normalized_snapshot.schema.json").read_text(encoding="utf-8"))
    sample = json.loads((ROOT / "docs/developer/design/snapshot.example.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    checks: list[dict] = []

    def check(name: str, instance: dict, expected_valid: bool) -> None:
        actual = validator.is_valid(instance)
        checks.append({"check": name, "expected_valid": expected_valid, "actual_valid": actual, "passed": actual == expected_valid})

    check("labelled synthetic example", sample, True)
    changed = copy.deepcopy(sample)
    changed["evidence"][0]["normalized_value"] = None
    check("known evidence cannot be null", changed, False)
    changed = copy.deepcopy(sample)
    changed["evidence"][1]["normalized_value"] = False
    check("not observed cannot silently become false", changed, False)
    changed = copy.deepcopy(sample)
    changed["evidence"][1]["availability_status"] = "known"
    changed["evidence"][1]["normalized_value"] = False
    check("explicit known false is valid", changed, True)
    changed = copy.deepcopy(sample)
    changed["target"]["bssid"] = None
    check("observed AP requires BSSID", changed, False)
    changed = copy.deepcopy(sample)
    changed["scope"]["intrusion_detection"] = True
    check("intrusion detection cannot enter declared scope", changed, False)
    changed = copy.deepcopy(sample)
    changed["api_key"] = "synthetic-not-a-real-secret"
    check("unrecognized top-level property rejected", changed, False)
    changed = copy.deepcopy(sample)
    changed["created_at"] = "not-a-timestamp"
    check("invalid timestamp rejected", changed, False)

    changed = copy.deepcopy(sample)
    changed.pop("assessment_mode")
    check("assessment mode is explicit", changed, False)
    changed = copy.deepcopy(sample)
    changed["scope"]["administration"] = True
    check("Quick cannot silently include administration", changed, False)
    changed = copy.deepcopy(sample)
    changed["scope"]["local_devices"] = True
    check("Quick does not start local device scope", changed, False)
    changed = copy.deepcopy(sample)
    changed["assessment_mode"] = "advanced"
    changed["scope"]["administration"] = True
    check("Advanced accepts missing administrative evidence", changed, True)
    changed = copy.deepcopy(sample)
    changed["evidence"][0]["source_type"] = "manually_provided"
    changed["evidence"][0]["information_basis"] = "reported"
    check("Quick excludes reported configuration", changed, False)
    changed["assessment_mode"] = "advanced"
    check("Advanced accepts unverified reported configuration", changed, True)
    changed = copy.deepcopy(sample)
    changed["evidence"][0]["verification_status"] = "verified"
    changed["evidence"][0]["notes"] = ""
    check("verified requires a recorded explanation", changed, False)

    docs = ROOT / "docs"
    broken = []
    count = 0
    for path in docs.rglob("*.md"):
        if path.name in {"architecture.md", "database.md", "user_guide.md"}:
            continue  # Upstream documentation is unchanged by this task.
        for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", path.read_text(encoding="utf-8")):
            target = match.group(1).split("#", 1)[0]
            if not target or re.match(r"^[a-zA-Z]+://", target):
                continue
            count += 1
            if not (path.parent / unquote(target)).exists():
                broken.append(f"{path.relative_to(ROOT)} -> {target}")
    checks.append({"check": "new documentation local links", "links_checked": count, "broken": broken, "passed": not broken})
    rules = re.findall(r"^\| (WIFI-[A-Z]+-\d{3})\b", (docs / "research/security_rules_catalog.md").read_text(encoding="utf-8"), re.M)
    criteria = re.findall(r"^\| (C-[A-Z]+)\b", (docs / "research/security_criteria.md").read_text(encoding="utf-8"), re.M)
    references = json.loads((docs / "research/reference_catalog.json").read_text(encoding="utf-8"))
    checks.append({"check": "draft registry IDs", "rule_ids": rules, "criterion_ids": criteria,
                   "passed": len(rules) == len(set(rules)) == 18 and len(criteria) == len(set(criteria)) == 12})
    catalog = (docs / "research/security_rules_catalog.md").read_text(encoding="utf-8")
    rule_rows = [line.split("|") for line in catalog.splitlines() if re.match(r"^\| WIFI-", line)]
    quick = [row[1].split(" — ", 1)[0].strip() for row in rule_rows if "; Q;" in row[2]]
    advanced = [row[1].split(" — ", 1)[0].strip() for row in rule_rows if "; A;" in row[2]]
    checks.append({"check": "explicit mode mapping", "quick_rule_ids": quick, "advanced_only_rule_ids": advanced,
                   "passed": len(quick) == 9 and len(advanced) == 9 and not set(quick) & set(advanced)})
    linked_rules = set(re.findall(r"WIFI-[A-Z]+-\d{3}", (docs / "research/security_criteria.md").read_text(encoding="utf-8")))
    checks.append({"check": "criteria map to all catalog rule IDs", "passed": linked_rules == set(rules)})
    checks.append({"check": "reference IDs unique", "entries": len(references),
                   "passed": len({item["id"] for item in references}) == len(references)})
    output = {"verified_at": datetime.now(timezone.utc).isoformat(), "design_version": "0.2-approved", "scope": "schema/documents verification; engine tests run separately with pytest",
              "passed": sum(item["passed"] for item in checks), "failed": sum(not item["passed"] for item in checks), "checks": checks}
    destination = ROOT / ".local/upgrade-v2/design-validation.json"
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: output[key] for key in ("scope", "passed", "failed")}, indent=2))
    if output["failed"]:
        print(json.dumps([item for item in checks if not item["passed"]], ensure_ascii=False, indent=2))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
