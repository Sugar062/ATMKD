"""Private, single-target assessment built on the existing capture and import services."""
import json
import logging
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from ai_core.analyzer import get_analyzer, is_configured
from ai_core.input import validate_ai_input
from collector.live import LiveCapture
from collector.connected import connect_usb
from collector.connected_nm import failed as connected_failed
from collector.usb_session import exclusive_usb
from processing.validate_ai_output import validate_ai_output
from .service import WifiEvidenceService
from .storage import AssessmentStorage, FAILED_DIR, STAGING_DIR, create_assessment_folder, prepare_root
from collector.pipeline import digest, validate
from knowledge_base.retriever import retrieve_knowledge
from processing.compact_evidence import build_compact_evidence
from processing.evidence_quality import evidence_quality
from ai_core.input import attach_context

logger = logging.getLogger(__name__)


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
    failure_reason = None
    try:
        result = get_analyzer().analyze(**payload)
        validate_ai_output(result, **payload)
    except Exception as exc:
        # Preserve an actionable local error while removing likely credentials.
        failure_reason = re.sub(r"(?i)(bearer\s+)[^\s,;]+", r"\1[redacted]", str(exc))[:500]
        status = f"AI analysis failed: {failure_reason}"
    else:
        if result["analysis_status"] == "completed":
            write_json(folder / "ai_output.json", result)
            manifest["files"].append("ai_output.json")
            status = "AI analysis completed"
    manifest["ai_status"] = status
    if failure_reason:
        manifest["ai_error"] = failure_reason
    temporary = folder / (uuid4().hex + ".tmp")
    write_json(temporary, manifest)
    temporary.replace(folder / "manifest.json")
    return status


class AssessmentAttempt:
    """Collect in a private sibling of the final records on the same filesystem."""

    def __init__(self, root, ssid, hidden, cancel, report, source, mode="Passive"):
        self.root = prepare_root(root if root is not None else AssessmentStorage().location)
        self.cancel, self.report, self.source = cancel, report, source
        self.phase = "Preparing Assessment"
        self.folder = create_assessment_folder(self.workspace(STAGING_DIR), ssid, hidden=hidden, mode=mode)

    def workspace(self, name):
        path = self.root / name
        if path.is_symlink():
            raise ValueError(f"Assessment workspace cannot be a symlink: {path}")
        return prepare_root(path)

    def move_to(self, parent):
        destination = parent / self.folder.name
        if destination.exists() or destination.is_symlink():
            raise FileExistsError(f"Assessment destination already exists: {destination}")
        return self.folder.rename(destination)

    def __enter__(self):
        return self

    def __exit__(self, kind, exc, trace):
        if exc is None:
            return
        status = "Cancelled" if isinstance(exc, InterruptedError) else "Failed"
        reason = getattr(exc, "message", str(exc)).strip()[:1200] or type(exc).__name__
        detail = f"{status} during {self.phase}: {reason}"
        try:
            write_json(self.folder / "failure.json", {
                "status": status.lower(), "stage": self.phase, "reason": reason,
                "error_type": type(exc).__name__, "source": self.source,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                **({"usb_reception": exc.usb_reception} if hasattr(exc, "usb_reception") else {}),
            })
            destination = self.move_to(self.workspace(FAILED_DIR))
        except (OSError, ValueError) as storage_error:
            detail += f"\nStaging: {self.folder}\nCould not archive attempt: {storage_error}"
        else:
            detail += f"\nAttempt details: {destination}"
        exc.assessment_detail = detail
        logger.warning("%s", detail)

    def stage(self, name):
        if self.cancel is not None and self.cancel.is_set():
            raise InterruptedError("Assessment cancelled")
        self.phase = name
        self.report(name)

    def finish(self, data, capture_name):
        self.stage("Saving Assessment files")
        result = persist_assessment(data, self.folder, capture_name, lambda stage: None)
        self.stage("Checking Assessment files")
        expected = {"full_evidence.json", "compact_evidence.json", "retrieved_knowledge.json",
                    "ai_input.json", "manifest.json"}
        if capture_name is not None:
            expected.add(capture_name)
        if {item.name for item in self.folder.iterdir()} != expected:
            raise ValueError("Assessment does not contain the required files for this Assessment scope")
        if any(not (self.folder / name).is_file() or not (self.folder / name).stat().st_size for name in expected):
            raise ValueError("Assessment contains a missing or empty file")

        def read(name):
            return json.loads((self.folder / name).read_text(encoding="utf-8"))

        manifest = read("manifest.json")
        if (set(manifest["files"]) != expected or manifest["assessment_id"] != data["full"]["assessment_id"]
                or read("full_evidence.json") != data["full"] or read("compact_evidence.json") != data["compact"]
                or read("retrieved_knowledge.json") != data["knowledge"]
                or read("ai_input.json") != {"evidence": data["compact"], "knowledge": data["knowledge"]}
                or (capture_name is not None and digest(self.folder / capture_name) != data["full"]["capture_metadata"]["sha256"])):
            raise ValueError("Saved Assessment files do not match the validated evidence")
        self.stage("Publishing Assessment")
        if self.cancel is not None and self.cancel.is_set():
            raise InterruptedError("Assessment cancelled before publishing")
        return dict(result, folder=self.move_to(self.root))


class RetryCollectionRequested(Exception):
    pass


def validate_output(data, capture, target=None, cancel=None):
    full=data['full']
    validate(full)
    validate_ai_input(dict(evidence=data['compact'],knowledge=data['knowledge']),require_context=True)
    connected=data['compact'].get('connected')
    if connected is not None and (connected['status']!='completed' or connected['outcome']!='verified'
                                or not connected['connected_security']['bssid_verified']):
        raise ValueError('Connected verification incomplete; Complete Assessment cannot be published')
    if capture is None:
        if full['assessment_mode']!='connected_only' or connected is None:
            raise ValueError('Partial scope contradicts available evidence')
        return
    if full['assessment_mode']=='connected_only' or not data['quality']['target_observed']:
        raise ValueError('Complete output requires real target evidence')
    if digest(capture)!=full['capture_metadata']['sha256']:
        raise ValueError('Capture SHA-256 mismatch')
    # Parse the actual PCAP through the existing reader and validators again at publication.
    assessment,targets=WifiEvidenceService().inspect_capture(capture,cancel,full.get('extensions',{}).get('collection'))
    if target is not None:
        provenance=full.get('extensions',{}).get('collection',{})
        if (provenance.get('source')!='live_capture' or provenance.get('capture_profile')!='advanced_passive'
                or provenance.get('target_bssid')!=target.bssid.lower()
                or provenance.get('frequency_mhz')!=target.metadata.get('frequency_mhz')):
            raise ValueError('Output acquisition provenance mismatch')
        if connected is not None:
            local=full.get('extensions',{}).get('connected_assessment',{}).get('local',{})
            if local.get('connected_bssid')!=target.bssid.lower(): raise ValueError('Connected target mismatch')
        if full['target_network']['bssid']!=target.bssid.lower(): raise ValueError('Output target mismatch')
        for field in ('channel','frequency_mhz'):
            if target.metadata.get(field) is not None and full['target_network'][field]!=target.metadata[field]:
                raise ValueError('Output target channel/frequency mismatch')
        actual=assessment.build(target.bssid.lower())
        for field in ('assessment_mode','target_network','frame_statistics','capture_metadata'):
            if actual[field]!=full[field]: raise ValueError('Output differs from actual capture metadata')
        actual_refs={r['id']:r for r in actual['evidence_references']}
        saved_refs={r['id']:r for r in full['evidence_references']}
        if any(saved_refs.get(k)!=v for k,v in actual_refs.items()): raise ValueError('Capture evidence references mismatch')
        if not any(t['bssid']==target.bssid.lower() for t in targets):
            raise ValueError('Output capture does not contain the selected target')


def assess(adapter, ap, cancel, report, duration=60, *, root=None, auto_analyze=False, connected_request=None, decide_partial=None):
    try:
        if adapter["bus"] != "USB" or adapter["id"] != ap.interface_id:
            raise ValueError("Scan again with the selected USB adapter")
        ap.bssid=ap.bssid.lower()
        with exclusive_usb(adapter["id"]):
            for retry in range(2):
                try:
                    result = _assess(adapter, ap, cancel, report, duration, root, connected_request, decide_partial)
                    break
                except RetryCollectionRequested:
                    if retry: raise InterruptedError('Collection retry limit reached; attempts retained')
    finally:
        if connected_request is not None:
            connected_request.take_secret()
    if auto_analyze and is_configured():
        report("AI Analysis")
        try:
            result["ai_status"] = analyze_saved(result["folder"])
        except Exception:
            result["ai_status"] = "AI analysis or output storage failed"
    report("AI Input Ready")
    return result


def _assess(adapter, ap, cancel, report, duration, root, connected_request, decide_partial=None):
    mode = "Connected" if connected_request is not None else "Passive"
    with AssessmentAttempt(root, ap.ssid, ap.ssid == "", cancel, report, "live_capture", mode=mode) as attempt:
        attempt.stage("Preparing Capture")
        path = attempt.folder / "capture.pcapng"

        def progress(message):
            if message.startswith("CAPTURING:"):
                attempt.phase = "Collecting Evidence"
                message = message.replace("CAPTURING:", "Collecting Evidence ·", 1)
            else:
                attempt.phase = message
            report(message)

        capture = LiveCapture()
        context = dict(source="live_capture", capture_profile="advanced_passive", target_bssid=ap.bssid,
                       target_channel=ap.metadata.get("channel"), frequency_mhz=ap.metadata.get("frequency_mhz"),
                       requested_duration_seconds=duration)
        service = WifiEvidenceService()
        passive_failure = None
        try:
            capture.run(adapter, ap, duration, path, cancel, progress)
            context.update(target_channel=ap.metadata.get("channel"), frequency_mhz=ap.metadata.get("frequency_mhz"))
            attempt.stage("Extracting Security Features")
            if not path.is_file() or not path.stat().st_size:
                raise ValueError("NO_EVIDENCE: capture file is missing or empty")
            assessment, targets = service.inspect_capture(path, cancel, context)
            if not any(item["bssid"] == ap.bssid.lower() for item in targets):
                raise ValueError("NO_EVIDENCE: target not observed. Refresh the scan and check the channel.")
        except InterruptedError:
            raise
        except (ValueError, RuntimeError, OSError) as exc:
            if connected_request is None or not capture.restoration_confirmed:
                raise
            passive_failure = {"stage": attempt.phase, "reason": str(exc)[:800]}
            logger.warning("Passive evidence unavailable after USB restoration: %s", passive_failure["reason"])
        if passive_failure:
            if decide_partial is None:
                raise ValueError('Complete Assessment requires Passive Evidence; Partial was not accepted')
            choice=decide_partial('passive_unavailable')
            if choice=='retry': raise RetryCollectionRequested('Retry requested; previous attempt retained')
            if choice!='partial': raise InterruptedError('Complete evidence unavailable; Partial was not accepted')
        connected = None
        if connected_request is not None:
            attempt.stage("Connecting selected USB to the confirmed AP")
            connected = connect_usb(adapter, ap, connected_request, cancel)
            if connected["link"] and connected["link"]["bssid"] != ap.bssid.lower():
                connected = connected_failed("bssid_or_channel_mismatch")
        if connected is not None and (connected['status']!='completed' or connected['outcome']!='verified'):
            raise ValueError('Connected evidence unavailable: '+connected['outcome']+'; '+(passive_failure['reason'] if passive_failure else 'Complete Assessment not published; evidence retained.'))
        if passive_failure:
            if not connected["link"]:
                raise ValueError(f'Passive evidence unavailable during {passive_failure["stage"]}: '
                                 f'{passive_failure["reason"]}\nConnected evidence unavailable: {connected["outcome"]}')
            data = service.build_connected_only(ap, connected, passive_failure, cancel, attempt.stage)
            path.unlink(missing_ok=True)
            attempt.stage("Validating assessment output...")
            validate_output(data,None,ap,cancel)
            result = attempt.finish(data, None)
        else:
            data = service.build_evidence(assessment, ap.bssid.lower(), cancel=cancel, report=attempt.stage,
                                          connected=connected)
            if not data["quality"]["target_observed"]:
                raise ValueError("NO_EVIDENCE: no valid target advertisement")
            attempt.stage("Validating assessment output...")
            validate_output(data,path,ap,cancel)
            result = attempt.finish(data, path.name)
    return result


def save_import(data, source, *, root=None, cancel=None):
    """Store a private replay bundle for a selected AP from an imported capture."""
    source = Path(source)
    ssid = data["full"]["target_network"]["ssid"]
    with AssessmentAttempt(root, ssid.get("value"), ssid.get("status") == "hidden",
                           cancel, lambda stage: None, "import_capture") as attempt:
        attempt.stage("Copying imported capture")
        with source.open("rb") as stream:
            name = "capture.pcapng" if stream.read(4) == b"\x0a\x0d\x0d\x0a" else "capture.pcap"
            stream.seek(0)
            path = attempt.folder / name
            with path.open("xb") as target:
                path.chmod(0o600)
                shutil.copyfileobj(stream, target)
        return attempt.finish(data, name)


def persist_assessment(data, folder, capture_name, stage, *, auto_analyze=False):
    full = data["full"]
    payload = dict(evidence=data["compact"], knowledge=data["knowledge"])
    validate_ai_input(payload, require_context=True)
    partial = full["assessment_mode"] == "connected_only"
    if partial != (capture_name is None):
        raise ValueError("Capture inventory contradicts the Assessment scope")
    files = {"full_evidence.json": full, "compact_evidence.json": payload["evidence"],
             "retrieved_knowledge.json": payload["knowledge"], "ai_input.json": payload}
    for name, value in files.items():
        write_json(folder / name, value)
    status = ("AI pending" if auto_analyze else "AI Input Ready") if is_configured() else "AI Model Not Configured"
    inventory = ([capture_name] if capture_name is not None else []) + [*files, "manifest.json"]
    write_json(folder / "manifest.json", {
        "assessment_id": full["assessment_id"], "schema_version": full["schema_version"],
        "created_at": full["created_at"],
        "capture_source": payload["evidence"]["assessment_context"]["acquisition_source"],
            "assessment_mode": "Connected" if "connected" in payload["evidence"] else "Passive",
        "evidence_quality": data["quality"], "ai_status": status,
        "anonymized": False, "files": inventory,
        **({"capture_profile": "advanced_passive",
            "analysis_contract_version": payload["evidence"]["assessment_context"]["contract_version"],
            "capture_limitations": full["capture_limitations"]}
           if payload["evidence"]["assessment_context"].get("capture_profile") == "advanced_passive" else {}),
                **({"assessment_profile": "connected", "connected_status": payload["evidence"]["connected"]["status"],
                    "connected_outcome": payload["evidence"]["connected"]["outcome"]}
                   if "connected" in payload["evidence"] else {}),
            **({"passive_status": "unavailable", "passive_failure": full["extensions"]["passive_failure"],
                "analysis_contract_version": payload["evidence"]["assessment_context"]["contract_version"]}
               if partial else {}),
    })
    stage("AI Input Ready")
    if status == "AI pending":
        stage("AI Analysis")
        try:
            status = analyze_saved(folder)
        except Exception:
            status = "AI analysis or output storage failed"
    return dict(data, folder=folder, ai_status=status)
