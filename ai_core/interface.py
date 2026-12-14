"""Shared AI provider interface consumed by the application layer."""
from __future__ import annotations

from abc import ABC, abstractmethod


class AIAnalyzer(ABC):
    @abstractmethod
    def analyze(self, evidence: dict, knowledge: list[dict]) -> dict:
        """Return an AI output contract success document or a structured error."""
        raise NotImplementedError
