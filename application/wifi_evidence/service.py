from __future__ import annotations

import json
import re
from pathlib import Path

from ai_core.input import attach_context
from collector.pipeline import Assessment, anonymize, validate
from collector.reader import PcapReader
from collector.scope import LIVE_LIMITATIONS
from knowledge_base.retriever import retrieve_knowledge
from processing.compact_evidence import build_compact_evidence, json_size_report
from processing.evidence_quality import evidence_quality


def validate_compact(compact):
    import jsonschema
    schema = json.loads((Path(__file__).resolve().parents[2] / "contracts/compact_input.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(compact)


class WifiEvidenceService:
    def __init__(self, reader=None):
        self.reader = reader

    def inspect_capture(self, path, cancel=None, capture_context=None):
        reader = self.reader or PcapReader()
        rows = reader.read(path, cancel=cancel)
        assessment = Assessment(rows, path, reader)
        assessment.capture_context = capture_context
        access_points = assessment.access_points()
        if cancel is not None and cancel.is_set():
            raise InterruptedError("Capture import cancelled")
        return assessment, access_points

    def build_evidence(self, assessment, bssid, anonymize_for_sharing=False, knowledge_enabled=True, cancel=None, report=lambda stage: None):
        if cancel is not None and cancel.is_set():
            raise InterruptedError("Evidence processing cancelled")
        full = assessment.build(bssid)
        context = getattr(assessment, "capture_context", None)
        if context and context.get("source") == "live_capture":
            if bssid.lower() != context["target_bssid"].lower():
                raise ValueError("Live evidence must match the explicitly selected target BSSID")
            full["extensions"]["collection"] = context
            full["capture_limitations"].extend(LIVE_LIMITATIONS)
        quality = evidence_quality(full, context.get("target_channel") if context else None)
        full["extensions"]["evidence_quality"] = quality
        validate(full)
        report("Building Compact Evidence")
        compact = build_compact_evidence(full)
        validate_compact(compact)
        attach_context(compact, full, quality)
        validate_compact(compact)
        report("Retrieving Knowledge")
        knowledge = retrieve_knowledge(compact, enabled=knowledge_enabled)
        shared_full = anonymize(full) if anonymize_for_sharing else None
        if cancel is not None and cancel.is_set():
            raise InterruptedError("Evidence processing cancelled")
        return {
            "full": full, "compact": compact, "knowledge": knowledge,
            "size": json_size_report(full, compact), "shared_full": shared_full, "quality": quality,
        }

    def export_bundle(self, full, folder, anonymized=True, knowledge_enabled=True):
        from copy import deepcopy
        shared = anonymize(full) if anonymized else deepcopy(full)
        validate(shared)
        compact = build_compact_evidence(shared)
        attach_context(compact, shared, shared.get("extensions", {}).get("evidence_quality") or evidence_quality(shared))
        validate_compact(compact)
        knowledge = retrieve_knowledge(compact, enabled=knowledge_enabled)
        context = shared.get("extensions", {}).get("collection", {})
        files = {"full_evidence.json": shared, "compact_evidence.json": compact,
                 "retrieved_knowledge.json": knowledge}
        files["manifest.json"] = {
            "assessment_id": shared["assessment_id"], "schema_version": shared["schema_version"],
            "created_at": shared["created_at"], "capture_source": context.get("source", "import_capture"),
            "capture_limitations": shared["capture_limitations"],
            "evidence_quality": shared.get("extensions", {}).get("evidence_quality", evidence_quality(shared)),
            "anonymized": anonymized, "files": [*files, "manifest.json"],
        }
        destination = Path(folder) / shared["assessment_id"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", shared["assessment_id"]):
            raise ValueError("Assessment ID must be a safe folder name")
        destination.mkdir(mode=0o700, parents=True, exist_ok=False)
        try:
            for name, value in files.items():
                with (destination / name).open("x", encoding="utf-8") as handle:
                    json.dump(value, handle, ensure_ascii=False, indent=2)
                (destination / name).chmod(0o600)
        except Exception:
            # Remove only this newly created incomplete bundle, never existing exports.
            for name in files:
                (destination / name).unlink(missing_ok=True)
            destination.rmdir()
            raise
        return destination
