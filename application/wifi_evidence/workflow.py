"""Private, single-target assessment built on the existing capture and import services."""
import json
from pathlib import Path
from uuid import uuid4

from ai_core.analyzer import get_analyzer, is_configured
from collector.live import LiveCapture
from processing.validate_ai_output import validate_ai_output
from .service import WifiEvidenceService, validate_compact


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
    validate_compact(payload["evidence"])
    if payload["evidence"]["assessment_id"] != manifest["assessment_id"]:
        raise ValueError("Assessment ID mismatch")
    if (folder / "ai_output.json").exists():
        raise FileExistsError("This assessment already has an AI output")
    if not is_configured():
        return "AI Model Not Configured"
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
    root = root or Path.home() / ".local/share/secure-wave/assessments"
    folder = root / uuid4().hex
    folder.mkdir(mode=0o700, parents=True)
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
    full = data["full"]
    payload = dict(evidence=data["compact"], knowledge=data["knowledge"])
    files = {"full_evidence.json": full, "compact_evidence.json": payload["evidence"],
             "retrieved_knowledge.json": payload["knowledge"], "ai_input.json": payload}
    try:
        for name, value in files.items():
            write_json(folder / name, value)
        status = "AI pending" if is_configured() else "AI Model Not Configured"
        inventory = ["capture.pcapng", *files, "manifest.json"]
        write_json(folder / "manifest.json", {
            "assessment_id": full["assessment_id"], "schema_version": full["schema_version"],
            "created_at": full["created_at"], "capture_source": context["source"],
            "evidence_quality": data["quality"], "ai_status": status,
            "anonymized": False, "files": inventory,
        })
        stage("AI Input Ready")
    except Exception:
        for name in [*files, "manifest.json", "ai_output.json"]:
            (folder / name).unlink(missing_ok=True)
        raise
    if status == "AI pending":
        try:
            status = analyze_saved(folder)
        except Exception:
            status = "AI analysis or output storage failed"
    return dict(data, folder=folder, ai_status=status)
