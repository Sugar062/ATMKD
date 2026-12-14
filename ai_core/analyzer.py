"""Stable provider entry point. The default is explicitly unconfigured."""
from __future__ import annotations

from ai_core.interface import AIAnalyzer


class AIAnalysisError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class UnconfiguredAnalyzer(AIAnalyzer):
    def analyze(self, evidence: dict, knowledge: list[dict]) -> dict:
        return {
            "schema_version": "1.0.0",
            "analysis_status": "error",
            "error": {"code": "AI_NOT_CONFIGURED", "message": "AI Model Not Configured"},
            "assessment_id": evidence.get("assessment_id"),
        }


_analyzer: AIAnalyzer = UnconfiguredAnalyzer()


def configure_analyzer(analyzer: AIAnalyzer) -> None:
    global _analyzer
    if not isinstance(analyzer, AIAnalyzer):
        raise TypeError("Analyzer must implement ai_core.interface.AIAnalyzer")
    _analyzer = analyzer


def get_analyzer() -> AIAnalyzer:
    return _analyzer


def is_configured() -> bool:
    return not isinstance(_analyzer, UnconfiguredAnalyzer)


def reset_analyzer() -> None:
    global _analyzer
    _analyzer = UnconfiguredAnalyzer()
