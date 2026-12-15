"""Explicit Chat Completions/Responses adapters with a shared HTTP boundary."""
from __future__ import annotations
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit, urlunsplit
from secure_wave.ai.prompt import PROMPT_VERSION, SYSTEM, payload_hash, validate_response
from secure_wave.domain.models import timestamp


def validate_url(value: str) -> str:
    p = urlsplit(value.strip())
    if p.scheme not in {"https", "http"} or not p.hostname or p.username or p.password or p.query or p.fragment or any(c.isspace() for c in value):
        raise ValueError("Base URL must be HTTP(S) without credentials, query, fragment or whitespace.")
    if p.scheme == "http" and p.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Use HTTPS. HTTP is allowed only for an explicitly configured local provider.")
    if re.search(r"/v(\d+)/v\1(?:/|$)",p.path):
        raise ValueError("Base URL repeats an API version. Use a single /v1 prefix when required.")
    try:
        p.port
    except ValueError:
        raise ValueError("Invalid endpoint port.") from None
    return urlunsplit((p.scheme, p.netloc, p.path.rstrip("/"), "", ""))


def origin(url: str) -> tuple:
    p = urlsplit(validate_url(url))
    return p.scheme, p.hostname.lower(), p.port or (443 if p.scheme == "https" else 80)


def endpoint_url(base: str, endpoint: str) -> str:
    p = urlsplit(validate_url(base))
    path = p.path.rstrip("/")
    while True:
        suffix=next((suffix for suffix in ("/chat/completions", "/responses", "/models") if path.endswith(suffix)),None)
        if not suffix:break
        path=path[:-len(suffix)]
    return urlunsplit((p.scheme, p.netloc, path + "/" + endpoint.lstrip("/"), "", ""))


def validate_headers(headers: dict) -> dict:
    if not isinstance(headers, dict) or len(headers) > 12:
        raise ValueError("Use at most 12 custom header string values.")
    forbidden = {"authorization", "host", "content-type", "content-length", "connection", "cookie",
                 "proxy-authorization", "user-agent", "transfer-encoding", "accept-encoding"}
    result = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,80}", name) or name.lower() in forbidden:
            raise ValueError("Invalid or reserved header. Do not impersonate another client.")
        if not isinstance(value, str) or not value or len(value) > 1000 or any(ord(c) < 32 or ord(c) > 126 for c in value):
            raise ValueError("Header values must be bounded printable ASCII without line breaks.")
        if name.lower() in {k.lower() for k in result}:
            raise ValueError("Duplicate custom header.")
        result[name] = value
    if len(json.dumps(result)) > 1900:
        raise ValueError("Custom headers exceed secure-storage size limits.")
    return result


def wire_schema(schema):
    """Keep ID uniqueness as a local check, outside the provider schema subset."""
    if isinstance(schema,dict):return {k:wire_schema(v) for k,v in schema.items() if k!="uniqueItems"}
    if isinstance(schema,list):return [wire_schema(v) for v in schema]
    return schema


@dataclass
class ProviderSettings:
    name: str = "Custom provider"
    provider_type: str = "openai-compatible"
    api_protocol: str = "chat_completions"
    base_url: str = "https://api.openai.com/v1"
    model_catalog_url: str = ""
    model: str = ""
    timeout: int = 45
    temperature: float = 0.2
    max_output_tokens: int = 2000
    send_temperature: bool = False
    token_parameter: str = "omit"
    response_format: str = "prompt-only"
    stream: bool = False
    retries: int = 0  # Catalog GET only; never automatically retry inference.
    custom_header_names: list[str] = field(default_factory=list)
    custom_headers_confirmed: bool = False

    def validate(self, require_model=True):
        validate_url(self.base_url)
        if self.model_catalog_url:
            validate_url(self.model_catalog_url)
        if self.provider_type != "openai-compatible" or self.api_protocol not in {"chat_completions", "responses"}:
            raise ValueError("Choose Chat Completions API or Responses API.")
        if (require_model and not self.model.strip()) or len(self.model) > 200 or not self.name.strip() or len(self.name) > 100:
            raise ValueError("Enter a provider name and model ID.")
        if not 1 <= self.timeout <= 180 or not 1 <= self.max_output_tokens <= 64000 or not 0 <= self.temperature <= 2 or self.retries not in {0, 1}:
            raise ValueError("Check timeout, tokens, temperature or GET retry count.")
        if self.token_parameter not in {"omit", "max_tokens", "max_completion_tokens", "max_output_tokens"} or self.response_format not in {"prompt-only", "json_object", "json_schema"}:
            raise ValueError("Unsupported request parameter setting.")
        validate_headers({k: "placeholder" for k in self.custom_header_names})

    @property
    def endpoint(self):
        return endpoint_url(self.base_url, "responses" if self.api_protocol == "responses" else "chat/completions")

    @property
    def catalog_endpoint(self):
        return validate_url(self.model_catalog_url) if self.model_catalog_url else endpoint_url(self.base_url, "models")


class Provider(Protocol):
    def test_connection(self) -> dict: ...
    def fetch_models(self, confirmed_catalog_origin=None) -> list[str]: ...
    def analyze(self, payload, confirmed_hash) -> dict: ...


class ProviderError(RuntimeError):
    def __init__(self, message, category="invalid_response", http_status=None, endpoint=None):
        super().__init__(message)
        self.category, self.http_status, self.endpoint = category, http_status, endpoint

    def diagnostics(self):
        return {"status": "Connection failed", "category": self.category, "message": str(self),
                "http_status": self.http_status, "endpoint": self.endpoint, "response_validation": "Failed"}


class ChatCompletionsAdapter:
    @staticmethod
    def body(s, instructions, text, schema=None):
        body = {"model": s.model, "messages": [{"role": "system", "content": instructions}, {"role": "user", "content": text}]}
        if s.token_parameter in {"max_tokens", "max_completion_tokens"}:
            body[s.token_parameter] = s.max_output_tokens
        if schema and s.response_format != "prompt-only":
            body["response_format"] = {"type": "json_object"} if s.response_format == "json_object" else {
                "type": "json_schema", "json_schema": {"name": "wifi_explanation", "strict": True, "schema": wire_schema(schema)}}
        return body

    @staticmethod
    def extract(data):
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise ProviderError("Invalid Response: choices/message content is missing.")
        choice = choices[0]
        if choice.get("finish_reason") in {"length", "content_filter", "tool_calls", "function_call"}:
            raise ProviderError("Incomplete or unsupported response. Check output tokens/model capabilities.", "incomplete")
        message = choice.get("message", {})
        if not isinstance(message, dict) or message.get("refusal"):
            raise ProviderError("Model refused the request; no valid analysis was saved.", "refusal")
        text = message.get("content")
        if not isinstance(text, str) or not text.strip():
            raise ProviderError("Empty response from selected model.")
        return text


class ResponsesAdapter:
    @staticmethod
    def body(s, instructions, text, schema=None):
        body = {"model": s.model, "instructions": instructions,
                "input": [{"role": "user", "content": [{"type": "input_text", "text": text}]}],
                "max_output_tokens": s.max_output_tokens, "store": False}
        if schema and s.response_format != "prompt-only":
            fmt = {"type": "json_object"} if s.response_format == "json_object" else {
                "type": "json_schema", "name": "wifi_explanation", "strict": True, "schema": wire_schema(schema)}
            body["text"] = {"format": fmt}
        return body

    @staticmethod
    def extract(data):
        status = data.get("status")
        if status != "completed" or data.get("error"):
            incomplete = status in {"incomplete", "in_progress", "queued"}
            raise ProviderError(("Incomplete" if incomplete else "Failed") + " Responses API result. Check token limit/model/provider status.",
                                "incomplete" if incomplete else "invalid_response")
        parts = []
        if not isinstance(data.get("output"), list):
            raise ProviderError("Invalid Responses output list.")
        for item in data["output"]:
            if not isinstance(item, dict) or item.get("type") != "message" or item.get("role") != "assistant":
                continue
            if item.get("status", "completed") != "completed":
                raise ProviderError("Incomplete assistant message.", "incomplete")
            for content in item.get("content", []):
                if content.get("type") == "refusal":
                    raise ProviderError("Model refused the request; no valid analysis was saved.", "refusal")
                if content.get("type") == "output_text" and isinstance(content.get("text"), str):
                    parts.append(content["text"])
        if not "".join(parts).strip():
            raise ProviderError("Responses API returned no assistant output text.")
        return "".join(parts)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class OpenAICompatible:
    """Explicit protocol, no auto-fallback and no automatic inference retry."""
    def __init__(self, settings, key, transport=None, custom_headers=None):
        settings.validate(require_model=False)
        if not key or len(key) > 2000 or any(c in key for c in "\r\n"):
            raise ValueError("API key is missing or invalid.")
        headers = validate_headers(custom_headers or {})
        if headers and (not settings.custom_headers_confirmed or set(headers) != set(settings.custom_header_names)):
            raise PermissionError("Confirm provider-permitted custom headers before sending.")
        self.settings, self.key, self.custom_headers = settings, key, headers
        self.transport = transport or urllib.request.build_opener(NoRedirect()).open
        self.adapter = ResponsesAdapter if settings.api_protocol == "responses" else ChatCompletionsAdapter
        self.last_diagnostics = {}

    def _error(self, exc, endpoint):
        code = exc.code
        raw = exc.read(8192).decode("utf-8", errors="replace").lower()
        if code == 401:
            category, message = "invalid_api_key", "Invalid API key. Check API Key."
        elif code == 403:
            category, message = "permission_denied", "Permission Denied. Check provider access and permitted client/header requirements. Do not impersonate another client."
        elif code == 404:
            category = "model_not_found" if "model" in raw else "unsupported_endpoint"
            message = ("Model Not Found. Check Model ID." if category == "model_not_found" else "Unsupported Endpoint. Check API Protocol and Base URL/catalog URL.") + " Invalid model or endpoint."
        elif code == 429 and any(x in raw for x in ("quota", "credit", "billing")):
            category, message = "insufficient_quota", "Quota exceeded / Insufficient Quota. Check provider billing."
        elif code == 429:
            category, message = "rate_limit", "Rate limited. Wait before manually retrying."
        elif code in {400, 422}:
            category, message = "unsupported_parameter", "Unsupported parameters or invalid request. Check protocol, Token Parameter and Response Format."
        elif 300 <= code < 400:
            category, message = "redirect_blocked", "Redirect blocked to protect credentials. Enter the final approved endpoint."
        else:
            category, message = "server_error", "Provider server/HTTP error. Try again later."
        return ProviderError(f"{message} (HTTP {code}). Rules remain available.", category, code, endpoint)

    @staticmethod
    def _read_json(response):
        raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ProviderError("Provider response exceeds 2 MB.")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ProviderError("Invalid JSON object returned by provider.")
        return result

    def _read_sse(self, response, started):
        total, lines, chunks, finish, usage = 0, [], [], None, {}
        for raw in response:
            total += len(raw)
            if total > 2_000_000 or time.monotonic() - started > self.settings.timeout:
                raise ProviderError("Streaming size/time limit exceeded. Request may have been billed.", "incomplete")
            line = raw.decode("utf-8").rstrip("\r\n")
            if line.startswith("data:"):
                lines.append(line[5:].lstrip())
            elif not line and lines:
                text, lines = "\n".join(lines), []
                if text == "[DONE]":
                    if self.settings.api_protocol == "chat_completions" and finish:
                        return {"choices": [{"message": {"content": "".join(chunks)}, "finish_reason": finish}], "usage": usage}
                    continue
                event = json.loads(text)
                if self.settings.api_protocol == "responses":
                    kind = event.get("type", "")
                    if kind in {"response.completed", "response.incomplete", "response.failed"}:
                        return event["response"]
                    if kind == "error":
                        raise ProviderError("Provider returned a streaming error.")
                else:
                    if event.get("error"):
                        raise ProviderError("Provider returned a streaming error.")
                    usage = event.get("usage") or usage
                    for choice in event.get("choices", []):
                        if choice.get("index", 0) != 0:
                            continue
                        delta = choice.get("delta", {})
                        if delta.get("refusal"):
                            raise ProviderError("Model refused the stream.", "refusal")
                        chunks.append(delta.get("content") or "")
                        finish = choice.get("finish_reason") or finish
        raise ProviderError("Incomplete event stream. Request may have been processed and billed.", "incomplete")

    def _http(self, url, body=None):
        headers = {"Authorization": "Bearer " + self.key, "Accept": "text/event-stream" if self.settings.stream and body else "application/json", **self.custom_headers}
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode("utf-8"),
                                         headers=headers, method="GET" if body is None else "POST")
        started = time.monotonic()
        attempts = self.settings.retries + 1 if body is None else 1
        for attempt in range(attempts):
            status = None
            try:
                with self.transport(request, timeout=self.settings.timeout) as response:
                    status = getattr(response, "status", 200)
                    if not isinstance(status, int):
                        status = 200
                    data = self._read_sse(response, started) if body is not None and self.settings.stream else self._read_json(response)
                self.last_diagnostics = {"provider": self.settings.name, "model": self.settings.model,
                    "protocol": self.settings.api_protocol, "endpoint": url, "http_status": status,
                    "duration_seconds": round(time.monotonic() - started, 3)}
                return data
            except ProviderError as exc:
                if exc.http_status is None:exc.http_status=status
                if exc.endpoint is None:exc.endpoint=url
                raise
            except urllib.error.HTTPError as exc:
                error = self._error(exc, url)
                if attempt + 1 < attempts and error.category in {"rate_limit", "server_error"}:
                    time.sleep(0.5)
                    continue
                raise error from None
            except (TimeoutError, socket.timeout):
                raise ProviderError("API timeout. The request may already have been processed and billed; review provider usage before retrying.", "timeout", endpoint=url) from None
            except urllib.error.URLError as exc:
                if isinstance(exc.reason, (ssl.SSLError, ssl.CertificateError)):
                    raise ProviderError("TLS Error. Check endpoint certificate/trust settings. Verification stays enabled.", "tls_error", endpoint=url) from None
                if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                    raise ProviderError("API timeout. The sent request may have been processed and billed.", "timeout", endpoint=url) from None
                raise ProviderError("Connection Error. Check Base URL/connectivity; rules remain available.", "connection_error", endpoint=url) from None
            except ssl.SSLError:
                raise ProviderError("TLS Error. Certificate verification remains enabled.", "tls_error", endpoint=url) from None
            except OSError:
                raise ProviderError("Connection Error. The request may have been sent; no automatic inference retry was attempted.", "connection_error", endpoint=url) from None
            except (ValueError, KeyError, TypeError, AttributeError):
                raise ProviderError("Invalid JSON/response structure returned by provider.", http_status=status, endpoint=url) from None

    def infer(self, instructions, text, schema=None):
        """Send an explicitly assembled prompt through the configured transport."""
        return self._infer(instructions, text, schema)

    def _infer(self, instructions, text, schema=None):
        self.settings.validate()
        body = self.adapter.body(self.settings, instructions, text, schema)
        if self.settings.send_temperature:
            body["temperature"] = self.settings.temperature
        if self.settings.stream:
            body["stream"] = True
        data = self._http(self.settings.endpoint, body)
        try:
            text=self.adapter.extract(data)
        except ProviderError as exc:
            exc.http_status=self.last_diagnostics.get("http_status");exc.endpoint=self.settings.endpoint
            raise
        return {"text": text, "usage": data.get("usage", {}), **self.last_diagnostics}

    def test_connection(self):
        result = self._infer("Return a short plain-text acknowledgement.", "Reply with OK.")
        return {**{k:v for k,v in result.items() if k != "text"}, "status": "Connection successful",
                "response_validation": "Complete text inference. Structured JSON was not tested."}

    def fetch_models(self, confirmed_catalog_origin=None):
        url = self.settings.catalog_endpoint
        if origin(url) != origin(self.settings.base_url) and confirmed_catalog_origin != url:
            raise PermissionError("Catalog is on another origin. Confirm that exact endpoint before sending credentials.")
        data = self._http(url)
        rows = data.get("data")
        if not isinstance(rows, list):
            raise ProviderError("Invalid model catalog. Check Model Catalog URL or enter Model ID manually.")
        models = sorted({r["id"] for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str) and 0 < len(r["id"]) <= 200})
        if not models:
            raise ProviderError("Empty model catalog. Keep or enter Model ID manually.")
        return models

    def analyze(self, payload, confirmed_hash):
        digest = payload_hash(payload)
        if digest != confirmed_hash:
            raise PermissionError("Preview and confirm the exact redacted payload before sending.")
        normalized = self._infer(SYSTEM, json.dumps(payload, ensure_ascii=False), payload["response_schema"])
        try:
            explanation = validate_response(normalized["text"], payload)
        except Exception:
            raise ProviderError("Invalid AI explanation: schema/reference/rule validation failed. Rules remain unchanged.") from None
        return {**{k:v for k,v in normalized.items() if k != "text"}, "status": "validated_structure",
                "explanation": explanation, "prompt_version": PROMPT_VERSION, "payload_hash": digest,
                "created_at": timestamp(), "limitations": "AI text is advisory; structure validation does not prove semantic accuracy."}
