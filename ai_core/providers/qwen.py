"""Local Ollama transport for the Capture Evidence analyzer. No startup I/O."""
from __future__ import annotations

from contextlib import closing
from http.client import HTTPConnection, HTTPException
import json
import os
import socket
from threading import Event, Thread
from time import monotonic

from ai_core.analyzer import AIAnalysisError, configure_analyzer, is_configured
from ai_core.interface import AIAnalyzer
from ai_core.providers.qwen_prompt import CONTEXT, CONTRACTS, MODEL, generate_request
from processing.validate_ai_output import validate_ai_output


def configure_default() -> None:
    if not is_configured() and os.getenv("SWA_AI_PROVIDER", "qwen").strip().lower() == "qwen":
        configure_analyzer(QwenAnalyzer())


def _check_cancel(cancel: Event) -> None:
    if cancel.is_set():
        raise AIAnalysisError("CANCELLED", "Analysis cancelled.")


def _post(payload: dict, timeout: float, cancel: Event) -> dict:
    # Connect directly to loopback. Never follow redirects or system proxies.
    deadline = monotonic() + timeout
    with closing(HTTPConnection("127.0.0.1", 11434, timeout=timeout)) as conn:
        conn.connect()
        sock = conn.sock
        finished = Event()

        def interrupt():
            # Abort a blocking read even when Ollama has not sent response headers yet.
            while not finished.wait(0.1):
                if cancel.is_set() or monotonic() >= deadline:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    return

        Thread(target=interrupt, daemon=True).start()
        try:
            _check_cancel(cancel)
            conn.request("POST", "/api/generate", json.dumps(payload), {"Content-Type": "application/json"})
            with conn.getresponse() as response:
                if response.status != 200:
                    raise AIAnalysisError("MODEL_UNAVAILABLE", f"Local Ollama returned HTTP {response.status}. Check {MODEL}, memory and context size.")
                data = response.read(1_048_577)
        finally:
            finished.set()
            _check_cancel(cancel)
            if monotonic() >= deadline:
                raise TimeoutError
    if len(data) > 1_048_576:
        raise ValueError("Oversized response")
    return json.loads(data)


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def _parse(reply: dict) -> dict:
    if reply.get("done") is not True or reply.get("done_reason") != "stop" or reply.get("model") != MODEL:
        raise ValueError("Incomplete or unexpected model response")
    if reply.get("prompt_eval_count", 0) + reply.get("eval_count", 0) >= CONTEXT:
        raise ValueError("Input may have been truncated")
    raw = reply["response"].strip()
    if raw.startswith("```") and raw.endswith("```"):
        raw = raw[3:-3].removeprefix("json").strip()
    return json.loads(raw, object_pairs_hook=_unique_object)


class QwenAnalyzer(AIAnalyzer):
    model = MODEL

    def __init__(self, timeout: float = 120):
        self.timeout = timeout
        self.metrics = {}

    def analyze(self, evidence: dict, knowledge: list[dict]) -> dict:
        return self.analyze_with_cancel(evidence, knowledge, Event())

    def analyze_with_cancel(self, evidence: dict, knowledge: list[dict], cancel: Event) -> dict:
        started = monotonic()
        self.metrics = {"json_valid": False, "schema_valid": False, "references_valid": False}
        try:
            import jsonschema

            _check_cancel(cancel)
            schema = json.loads((CONTRACTS / "compact_input.schema.json").read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator(schema).validate(evidence)
            request = generate_request(evidence, knowledge)
            reply = _post(request, self.timeout, cancel)
            _check_cancel(cancel)
            for key in ("prompt_eval_count", "eval_count", "load_duration", "total_duration",
                        "prompt_eval_duration", "eval_duration"):
                if isinstance(reply.get(key), int):
                    self.metrics[key] = reply[key]
            result = _parse(reply)
            self.metrics["json_valid"] = True
            contract = json.loads((CONTRACTS / "ai_output.schema.json").read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator(contract["oneOf"][0]).validate(result)
            self.metrics["schema_valid"] = True
            validate_ai_output(result, evidence, knowledge)
            jsonschema.Draft202012Validator(request["format"]).validate(result)
            self.metrics["references_valid"] = True
            _check_cancel(cancel)
            return result
        except AIAnalysisError as exc:
            code, message = exc.code, exc.message
        except TimeoutError:
            code, message = "TIMEOUT", "Local Qwen analysis timed out. Try a smaller capture."
        except (OSError, HTTPException, ImportError, MemoryError):
            code = "MODEL_UNAVAILABLE"
            message = f"Check local Ollama, {MODEL}, Python dependencies and available memory."
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError, jsonschema.ValidationError):
            code, message = "INVALID_OUTPUT", "Invalid or incomplete evidence, model JSON or references."
        finally:
            self.metrics["elapsed_seconds"] = monotonic() - started
        return {"schema_version": "1.0.0", "analysis_status": "error",
                "assessment_id": evidence.get("assessment_id"), "error": {"code": code, "message": message}}
