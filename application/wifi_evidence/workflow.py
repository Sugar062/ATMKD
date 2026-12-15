"""Private, single-target assessment built on the existing capture and import services."""
import json
import shutil
from pathlib import Path
from uuid import uuid4

from ai_core.analyzer import get_analyzer, is_configured
from ai_core.input import validate_ai_input
from collector.live import LiveCapture
from processing.validate_ai_output import validate_ai_output
from .service import WifiEvidenceService
from .storage import AssessmentStorage, create_assessment_folder
from collector.pipeline import digest, validate
from knowledge_base.retriever import retrieve_knowledge
from processing.compact_evidence import build_compact_evidence
from processing.evidence_quality import evidence_quality
from ai_core.input import attach_context


def write_json(path, value):
    data = json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    with path.open("x", encoding="utf-8") as handle:
        path.chmod(0o600)
        handle.write(data)


def analyze_saved(folder):
    """Use only the stored input, including when replaying without the adapter."""
    folder = Path(folder)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    payload = json.loads((folder / "ai_input.json").read_text(encoding="utf-8"))
    validate_ai_input(payload)
    if payload["evidence"]["assessment_id"] != manifest["assessment_id"]:
        raise ValueError("Assessment ID mismatch")
    if (folder / "ai_output.json").exists():
        raise FileExistsError("This assessment already has an AI output")
    if not is_configured():
        return "AI Model Not Configured"
    if "assessment_context" not in payload["evidence"]:
        # Preserve the original archive and build a versioned replay from Full Evidence.
        full = json.loads((folder / "full_evidence.json").read_text(encoding="utf-8"))
        validate(full)
        if full["assessment_id"] != manifest["assessment_id"]:
            raise ValueError("Full Evidence assessment ID mismatch")
        compact = build_compact_evidence(full)
        quality = full.get("extensions", {}).get("evidence_quality") or evidence_quality(full)
        attach_context(compact, full, quality)
        payload = dict(evidence=compact, knowledge=retrieve_knowledge(compact))
        validate_ai_input(payload, require_context=True)
        replay = folder / "ai_input_replay.json"
        if replay.exists():
            if json.loads(replay.read_text(encoding="utf-8")) != payload:
                raise ValueError("Saved replay input differs from the current contract or Knowledge Base")
        else:
            write_json(replay, payload)
        if replay.name not in manifest["files"]:
            manifest["files"].append(replay.name)
    status = "AI analysis failed"
    try:
        result = get_analyzer().analyze(**payload)
        validate_ai_output(result, **payload)
    except Exception:
        # Do not persist provider exceptions, which may contain credentials.
        pass
    else:
        if result["analysis_status"] == "completed":
            write_json(folder / "ai_output.json", result)
            manifest["files"].append("ai_output.json")
            status = "AI analysis completed"
    manifest["ai_status"] = status
    temporary = folder / (uuid4().hex + ".tmp")
    write_json(temporary, manifest)
    temporary.replace(folder / "manifest.json")
    return status


def assess(adapter, ap, cancel, report, *, root=None, duration=30):
    def stage(name):
        if cancel.is_set():
            raise InterruptedError("Assessment cancelled")
        report(name)

    stage("Preparing Capture")
    if adapter["bus"] != "USB" or adapter["id"] != ap.interface_id:
        raise ValueError("Scan again with the selected USB adapter")
    root = root if root is not None else AssessmentStorage().location
    folder = create_assessment_folder(root, ap.ssid, hidden=ap.ssid == "")
    path = folder / "capture.pcapng"

    def progress(message):
        if message.startswith("CAPTURING:"):
            message = message.replace("CAPTURING:", "Collecting Evidence ·", 1)
        report(message)

    LiveCapture().run(adapter, ap, duration, path, cancel, progress)
    stage("Extracting Security Features")
    context = dict(source="live_capture", target_bssid=ap.bssid,
                   target_channel=ap.metadata.get("channel"),
                   frequency_mhz=ap.metadata.get("frequency_mhz"),
                   requested_duration_seconds=duration)
    service = WifiEvidenceService()
    assessment, targets = service.inspect_capture(path, cancel, context)
    if not any(item["bssid"] == ap.bssid.lower() for item in targets):
        raise ValueError("NO_EVIDENCE: target not observed. Refresh the scan and check the channel.")
    data = service.build_evidence(assessment, ap.bssid.lower(), cancel=cancel, report=stage)
    if not data["quality"]["target_observed"]:
        raise ValueError("NO_EVIDENCE: no valid target advertisement")
    return persist_assessment(data, folder, path.name, stage, auto_analyze=True)


def save_import(data, source, *, root=None):
    """Store a private replay bundle for a selected AP from an imported capture."""
    source = Path(source)
    root = root if root is not None else AssessmentStorage().location
    ssid = data["full"]["target_network"]["ssid"]
    folder = create_assessment_folder(root, ssid.get("value"), hidden=ssid.get("status") == "hidden")
    try:
        with source.open("rb") as stream:
            name = "capture.pcapng" if stream.read(4) == b"\x0a\x0d\x0d\x0a" else "capture.pcap"
            stream.seek(0)
            path = folder / name
            with path.open("xb") as target:
                path.chmod(0o600)
                shutil.copyfileobj(stream, target)
        if digest(path) != data["full"]["capture_metadata"]["sha256"]:
            raise ValueError("Capture changed since it was inspected. Reopen it before saving.")
        return persist_assessment(data, folder, name, lambda stage: None)
    except Exception:
        shutil.rmtree(folder)
        raise


def persist_assessment(data, folder, capture_name, stage, *, auto_analyze=False):
    full = data["full"]
    payload = dict(evidence=data["compact"], knowledge=data["knowledge"])
    validate_ai_input(payload, require_context=True)
    files = {"full_evidence.json": full, "compact_evidence.json": payload["evidence"],
             "retrieved_knowledge.json": payload["knowledge"], "ai_input.json": payload}
    try:
        for name, value in files.items():
            write_json(folder / name, value)
        status = ("AI pending" if auto_analyze else "AI Input Ready") if is_configured() else "AI Model Not Configured"
        inventory = [capture_name, *files, "manifest.json"]
        write_json(folder / "manifest.json", {
            "assessment_id": full["assessment_id"], "schema_version": full["schema_version"],
            "created_at": full["created_at"],
            "capture_source": payload["evidence"]["assessment_context"]["acquisition_source"],
            "evidence_quality": data["quality"], "ai_status": status,
            "anonymized": False, "files": inventory,
        })
        stage("AI Input Ready")
    except Exception:
        for name in [*files, "manifest.json", "ai_output.json"]:
            (folder / name).unlink(missing_ok=True)
        raise
    if status == "AI pending":
        stage("AI Analysis")
        try:
            status = analyze_saved(folder)
        except Exception:
            status = "AI analysis or output storage failed"
    return dict(data, folder=folder, ai_status=status)
