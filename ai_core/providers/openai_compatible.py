"""Capture assessment adapter using the existing configurable HTTP transport."""
import json

from ai_core.egress import validate_capture_egress
from ai_core.input import schema, validate_ai_input
from ai_core.interface import AIAnalyzer
from ai_core.prompt import SYSTEM
from knowledge_base.retriever import retrieve_knowledge
from processing.validate_ai_output import validate_ai_output
from secure_wave.ai.provider import OpenAICompatible


class CaptureOpenAIAnalyzer(AIAnalyzer):
    def __init__(self, settings, key, *, transport=None, custom_headers=None):
        self.client = OpenAICompatible(settings, key, transport=transport, custom_headers=custom_headers)

    def analyze(self, evidence: dict, knowledge: list[dict]) -> dict:
        payload = {"evidence": evidence, "knowledge": knowledge}
        validate_ai_input(payload, require_context=True)
        validate_capture_egress(evidence)
        if knowledge != retrieve_knowledge(evidence):
            raise ValueError("Review and refresh trusted Knowledge before submitting")
        output_schema = schema("ai_output.schema.json")
        # Transport supports plain JSON even when a server cannot enforce oneOf.
        expected = output_schema["oneOf"][0]
        response = self.client.infer(SYSTEM, json.dumps(payload, ensure_ascii=False), expected)
        result = json.loads(response["text"])
        if result.get("analysis_status") == "completed" and result.get("schema_version") != "1.1.0":
            raise ValueError("Capture provider must return Output 1.1.0")
        validate_ai_output(result, evidence, knowledge)
        return result
