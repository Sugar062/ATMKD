"""Read-only hardware check; raw identifiers remain in ignored .local files."""
import json
import sys
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
from secure_wave.collectors.native_wifi import scan_native
from secure_wave.collectors.netsh_scanner import scan_netsh

directory = ROOT / ".local" / "phase3"
directory.mkdir(parents=True, exist_ok=True)
summary = {}
for name, call in (("native", scan_native), ("netsh", scan_netsh)):
    try:
        result = call()
        (directory / (name + ".json")).write_text(json.dumps(asdict(result), indent=2), encoding="utf-8")
        summary[name] = {"count": len(result.access_points), "interfaces": len(result.interfaces),
                         "freshness": result.freshness, "warnings": result.warnings,
                         "security_fields_present": sorted({k for ap in result.access_points for k in ap.security})}
    except Exception as exc:
        summary[name] = {"error": str(exc)}
(directory / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(json.dumps(summary, indent=2))
