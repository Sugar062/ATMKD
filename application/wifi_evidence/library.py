"""Read saved assessments, export snapshots and replay without editing the archive."""
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import tempfile

from jsonschema import ValidationError

from ai_core.analyzer import is_configured
from ai_core.input import validate_ai_input
from collector.pipeline import anonymize
from processing.validate_ai_output import validate_ai_output
from .workflow import analyze_saved, write_json
from .storage import FAILED_DIR, STAGING_DIR


def read_object(folder, name):
    with (folder / name).open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{name} must contain a JSON object.")
    return data


def assessment_mode(manifest, compact):
    return manifest.get("assessment_mode") or ("Connected" if "connected" in compact else "Passive")


@dataclass(frozen=True)
class AssessmentRecord:
    folder: Path
    identity: str
    name: str
    date: str
    protocol: str
    source: str
    frames: int
    quality: str
    ai_status: str
    risk: str
    mode: str = "Passive"

    @property
    def sort_date(self):
        try:
            date = datetime.fromisoformat(self.date.replace("Z", "+00:00"))
            return (date if date.tzinfo else date.replace(tzinfo=timezone.utc)).timestamp()
        except (ValueError, OverflowError, OSError):
            return float("-inf")


class AssessmentLibrary:
    def __init__(self, storage):
        self.storage = storage
        self.analysis_root = storage.config.parent / "assessment-analyses"

    def analysis_path(self, folder, identity):
        key = sha256(f"{folder.resolve()}\0{identity}".encode()).hexdigest()
        return self.analysis_root / key / "ai_output.json"

    def assessment(self, folder):
        folder = Path(folder).resolve()
        manifest = read_object(folder, "manifest.json")
        full = read_object(folder, "full_evidence.json")
        compact = read_object(folder, "compact_evidence.json")
        identity = manifest["assessment_id"]
        if not isinstance(identity, str) or not identity or full["assessment_id"] != identity or compact["assessment_id"] != identity:
            raise ValueError("Saved Assessment IDs do not match.")
        with (folder / "retrieved_knowledge.json").open(encoding="utf-8") as handle:
            knowledge = json.load(handle)
        if not isinstance(knowledge, list):
            raise ValueError("Retrieved Knowledge must be a JSON list.")
        quality = manifest.get("evidence_quality") or full.get("extensions", {}).get("evidence_quality") or {}
        ai_status = manifest.get("ai_status", "AI status unavailable")
        result = dict(folder=folder, manifest=manifest, full=full, compact=compact, knowledge=knowledge,
                      quality=quality, ai_status=ai_status, ai_output=None, played=False)
        saved_output = folder / "ai_output.json"
        sidecar = self.analysis_path(folder, identity)
        for output in (saved_output, sidecar):
            if not output.is_file():
                continue
            try:
                candidate = read_object(output.parent, output.name)
                input_name = "ai_input.json"
                if output == saved_output and (folder / "ai_input_replay.json").is_file():
                    input_name = "ai_input_replay.json"
                payload = read_object(folder, input_name)
                validate_ai_input(payload)
                if payload["evidence"]["assessment_id"] != identity:
                    raise ValueError("Saved AI Input ID does not match.")
                validate_ai_output(candidate, **payload)
                if candidate["analysis_status"] == "completed":
                    result.update(ai_status="AI analysis completed", ai_output=candidate, played=output == sidecar)
                    break
                result["ai_status"] = "AI analysis failed"
            except (OSError, ValueError, KeyError, TypeError, ValidationError):
                result["ai_status"] = "Invalid AI output"
        else:
            if result["ai_status"].casefold() == "ai analysis completed":
                result["ai_status"] = "AI output unavailable"
        return result

    def records(self):
        records, warnings = [], []
        for root in self.storage.roots():
            try:
                folders = list(root.iterdir())
            except FileNotFoundError:
                continue
            except OSError:
                warnings.append(f"Cannot read {root}")
                continue
            for folder in folders:
                if folder.name in {FAILED_DIR, STAGING_DIR}:
                    continue
                if folder.is_symlink() or not folder.is_dir() or not (folder / "manifest.json").is_file():
                    continue
                try:
                    data = self.assessment(folder)
                    target = data["full"]["target_network"]
                    ssid = target["ssid"]
                    name = ssid.get("value") or ("Hidden Network" if ssid.get("status") == "hidden" else "Unknown SSID")
                    protocols = {str(protocol) for variant in data["compact"].get("advertised_security", [])
                                 for protocol in (variant["features"].get("security_protocol", {}).get("value") or [])}
                    manifest = data["manifest"]
                    risk = (data["ai_output"] or {}).get("overall_risk")
                    records.append(AssessmentRecord(
                        data["folder"], manifest["assessment_id"], name, manifest.get("created_at", ""),
                        ", ".join(sorted(protocols)) or "Unknown", manifest.get("capture_source", "Unknown"),
                        data["compact"]["observations"]["frame_statistics"]["total_frames"],
                        data["quality"].get("status", "Unknown"), data["ai_status"],
                        risk if risk in {"LOW", "MEDIUM", "HIGH"} else "",
                        assessment_mode(manifest, data["compact"]),
                    ))
                except (OSError, ValueError, KeyError, TypeError, AttributeError):
                    warnings.append(f"Cannot read Assessment in {folder}")
        return sorted(records, key=lambda record: record.sort_date, reverse=True), warnings

    def replay(self, folder):
        """Analyze the exact saved input through the existing workflow in a private copy."""
        saved = self.assessment(folder)
        if saved["ai_output"] is not None:
            raise ValueError("This Assessment already has a valid AI analysis.")
        if not is_configured():
            raise ValueError("AI Model Not Configured")
        payload = read_object(saved["folder"], "ai_input.json")
        if not payload["evidence"].get("assessment_context"):
            raise ValueError("This historical AI Input predates the current contract. It remains available to view and export.")
        validate_ai_input(payload, require_context=True)
        identity = saved["manifest"]["assessment_id"]
        if identity != payload["evidence"]["assessment_id"]:
            raise ValueError("Saved AI Input ID does not match.")
        output = self.analysis_path(saved["folder"], identity)
        output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output.parent) as directory:
            workspace = Path(directory)
            write_json(workspace / "manifest.json", saved["manifest"])
            write_json(workspace / "ai_input.json", payload)
            status = analyze_saved(workspace)
            if status != "AI analysis completed":
                raise ValueError(status)
            # Publish the validated output exclusively. Nothing is written to the archive.
            output.hardlink_to(workspace / "ai_output.json")
        return self.assessment(folder)


def export_assessment(folder, destination):
    """Export existing JSON with sharing redaction, without rebuilding stored Evidence or Knowledge."""
    folder = Path(folder)
    full = read_object(folder, "full_evidence.json")
    compact = read_object(folder, "compact_evidence.json")
    manifest = read_object(folder, "manifest.json")
    identity = manifest["assessment_id"]
    if (not isinstance(identity, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identity)
            or full["assessment_id"] != identity or compact["assessment_id"] != identity):
        raise ValueError("Invalid Assessment ID for export.")
    with (folder / "retrieved_knowledge.json").open(encoding="utf-8") as handle:
        knowledge = json.load(handle)
    shared = anonymize(full)
    compact["privacy"]["anonymized"] = True
    files = dict(full_evidence=shared, compact_evidence=compact, retrieved_knowledge=knowledge)
    files["manifest"] = {key: manifest[key] for key in ("assessment_id", "schema_version", "created_at",
                                                        "capture_source", "evidence_quality", "assessment_mode",
                                                        "passive_status", "analysis_contract_version") if key in manifest}
    files["manifest"].update(anonymized=True, capture_limitations=shared["capture_limitations"],
                             files=[f"{name}.json" for name in files])
    path = Path(destination) / identity
    path.mkdir(mode=0o700, parents=True)
    try:
        for name, value in files.items():
            write_json(path / f"{name}.json", value)
    except Exception:
        shutil.rmtree(path)
        raise
    return path
