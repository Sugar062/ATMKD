"""Coordinate collection, immutable assessment and explicit AI calls."""
from dataclasses import asdict

from secure_wave.ai.credentials import read_key, read_headers
from secure_wave.ai.prompt import build_payload
from secure_wave.ai.provider import OpenAICompatible, ProviderSettings
from secure_wave.collectors.scanner import scan_networks
from database.edition_repository import EditionRepository
from secure_wave.domain.models import AccessPoint
from secure_wave.normalization.evidence import snapshot_for
from secure_wave.normalization.evidence import validate_snapshot
from secure_wave.security.assessment import assess


class AnalyzerService:
    def __init__(self, repository: EditionRepository):
        self.repository = repository

    def scan(self, interface_id=None, cancel=None):
        outcome = scan_networks(interface_id, cancel)
        if cancel and cancel.is_set():
            raise InterruptedError("Scan cancelled; no result saved")
        self.repository.save_scan(asdict(outcome))
        return outcome

    def assess(self, snapshot: dict, progress=lambda stage: None):
        progress("Preparing Data")
        validate_snapshot(snapshot)
        progress("Evaluating Security Rules")
        result = assess(snapshot)
        progress("Saving Results")
        self.repository.save_assessment(snapshot, result)
        return result

    def record_ai_status(self, result, status, reason):
        self.repository.save_ai(result["assessment_id"], {"status": status, "reason": reason})

    def analyze_ai(self, snapshot, result, confirmed_hash, progress=lambda stage: None):
        self.repository.save_assessment(snapshot, result)
        settings = ProviderSettings(**(self.repository.provider_settings() or {}))
        try:
            key = read_key("configured-provider")
            if not key:
                raise ValueError("Configure an API key for this session or Windows Credential Manager")
            client = OpenAICompatible(settings, key, custom_headers=read_headers())
            analysis = client.analyze(build_payload(snapshot, result), confirmed_hash)
        except Exception:
            progress("Saving Results")
            self.repository.save_ai(result["assessment_id"], {"status": "failed", "provider": settings.name,
                                    "model": settings.model, "error": "API/response validation failed; deterministic results retained."})
            raise
        progress("Saving Results")
        self.repository.save_ai(result["assessment_id"], analysis)
        return analysis
