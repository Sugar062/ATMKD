from __future__ import annotations

from collector.pipeline import Assessment, anonymize, validate
from collector.reader import PcapReader
from knowledge_base.retriever import retrieve_knowledge
from processing.compact_evidence import build_compact_evidence, json_size_report


class WifiEvidenceService:
    def __init__(self, reader=None):
        self.reader = reader

    def inspect_capture(self, path, cancel=None):
        reader = self.reader or PcapReader()
        rows = reader.read(path, cancel=cancel)
        assessment = Assessment(rows, path, reader)
        access_points = assessment.access_points()
        return assessment, access_points

    def build_evidence(self, assessment, bssid, anonymize_for_sharing=False, knowledge_enabled=True):
        full = assessment.build(bssid)
        validate(full)
        compact = build_compact_evidence(full)
        knowledge = retrieve_knowledge(compact, enabled=knowledge_enabled)
        shared_full = anonymize(full) if anonymize_for_sharing else None
        return {
            "full": full, "compact": compact, "knowledge": knowledge,
            "size": json_size_report(full, compact), "shared_full": shared_full,
        }
