"""Synthetic HTTP fixtures only. No live credentials or provider requests."""
import copy
import io
import json
import ssl
import urllib.error
from dataclasses import asdict
from unittest.mock import Mock

import pytest

from secure_wave.ai.config_import import import_provider, read_config
from secure_wave.ai.prompt import validate_response
from secure_wave.ai.provider import OpenAICompatible, ProviderError, ProviderSettings, endpoint_url, validate_headers
from tests.test_ai_v02 import payload, response


def http(data):
    return io.BytesIO(json.dumps(data).encode())


def responses(text="OK", status="completed"):
    return {"status": status, "output": [{"type": "reasoning", "summary": []},
        {"type": "message", "role": "assistant", "status": "completed", "content": [{"type": "output_text", "text": text}]}], "usage": {"input_tokens": 12, "output_tokens": 4}}


@pytest.mark.parametrize("protocol", ["chat_completions", "responses"])
@pytest.mark.parametrize("fmt", ["prompt-only", "json_object", "json_schema"])
def test_distinct_wire_contract(protocol, fmt):
    p = payload()
    data = responses(json.dumps(response(p))) if protocol == "responses" else {"choices": [{"message": {"content": json.dumps(response(p))}, "finish_reason": "stop"}]}
    transport = Mock(return_value=http(data))
    s = ProviderSettings(model="manually-entered-custom-model", api_protocol=protocol, response_format=fmt, token_parameter="max_completion_tokens", max_output_tokens=1234)
    client = OpenAICompatible(s, "synthetic-not-secret", transport)
    from secure_wave.ai.prompt import payload_hash
    result = client.analyze(p, payload_hash(p))
    body = json.loads(transport.call_args.args[0].data)
    if protocol == "responses":
        assert "input" in body and "instructions" in body and "messages" not in body
        assert body["max_output_tokens"] == 1234 and "max_completion_tokens" not in body
        assert ("text" in body) == (fmt != "prompt-only")
    else:
        assert "messages" in body and "input" not in body and body["max_completion_tokens"] == 1234
        assert ("response_format" in body) == (fmt != "prompt-only")
    assert result["protocol"] == protocol and transport.call_count == 1


@pytest.mark.parametrize("base,end,expected", [
    ("https://example.test/v1", "responses", "https://example.test/v1/responses"),
    ("https://example.test/v1/responses/", "responses", "https://example.test/v1/responses"),
    ("https://example.test/v1/chat/completions", "responses", "https://example.test/v1/responses"),
    ("https://example.test/api/openai", "models", "https://example.test/api/openai/models")])
def test_url_construction(base, end, expected):
    assert endpoint_url(base, end) == expected


@pytest.mark.parametrize("status", ["failed", "incomplete", "in_progress", "cancelled"])
def test_non_completed_responses_rejected(status):
    client = OpenAICompatible(ProviderSettings(model="test", api_protocol="responses"), "not-real", Mock(return_value=http(responses(status=status))))
    with pytest.raises(ProviderError):
        client.test_connection()


def test_refusal_empty_and_reasoning_only():
    for data in [responses(""), {"status": "completed", "output": [{"type": "reasoning"}]},
                 {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [{"type": "refusal", "refusal": "No"}]}]}]:
        with pytest.raises(ProviderError):
            OpenAICompatible(ProviderSettings(model="test", api_protocol="responses"), "not-real", Mock(return_value=http(data))).test_connection()


def test_fetch_models_origin_boundary_and_manual_id_retained():
    s = ProviderSettings(model="manual-model", model_catalog_url="https://catalog.example/v1/models")
    transport = Mock(return_value=http({"data": [{"id": "custom-b"}, {"id": "custom-a"}]}))
    c = OpenAICompatible(s, "synthetic-not-real", transport)
    with pytest.raises(PermissionError):
        c.fetch_models()
    assert transport.call_count == 0
    assert c.fetch_models(s.model_catalog_url) == ["custom-a", "custom-b"]
    assert s.model == "manual-model"
    assert transport.call_args.args[0].method == "GET"


@pytest.mark.parametrize("data", [{"data": []}, {"models": []}, []])
def test_bad_model_catalog(data):
    s = ProviderSettings(model="keep-manual")
    with pytest.raises(ProviderError):
        OpenAICompatible(s, "not-real", Mock(return_value=http(data))).fetch_models()
    assert s.model == "keep-manual"


def test_toml_multiple_providers_explicit_selection_and_masking(tmp_path):
    p = tmp_path / "user-selected.toml"
    p.write_text('model_provider="one"\nmodel="custom-model"\nreview_model="ignored"\n[model_providers.one]\nname="One"\nbase_url="https://example.test/v1"\nwire_api="responses"\nexperimental_bearer_token="synthetic-token"\nhttp_headers={"x-provider-token"="synthetic-header"}\n[model_providers.two]\nbase_url="https://other.test/v1"\nwire_api="chat"\n', encoding="utf-8")
    original = p.read_bytes()
    config = read_config(str(p))
    assert len(config["providers"]) == 2
    imported = import_provider(config, "one")
    preview = json.dumps(imported["preview"])
    assert "synthetic-token" not in preview and "synthetic-header" not in preview
    assert imported["settings"]["api_protocol"] == "responses"
    assert imported["settings"]["custom_headers_confirmed"] is False
    assert import_provider(config, "two")["settings"]["api_protocol"] == "chat_completions"
    assert p.read_bytes() == original


def test_custom_headers_require_confirmation_and_never_in_settings():
    headers = {"x-provider-token": "synthetic-header"}
    s = ProviderSettings(model="test", custom_header_names=list(headers))
    with pytest.raises(PermissionError):
        OpenAICompatible(s, "not-real", custom_headers=headers)
    s.custom_headers_confirmed = True
    transport = Mock(return_value=http({"choices": [{"message": {"content": "OK"}}]}))
    OpenAICompatible(s, "not-real", transport, headers).test_connection()
    assert transport.call_args.args[0].get_header("X-provider-token") == "synthetic-header"
    assert "synthetic-header" not in json.dumps(asdict(s))
    for invalid in [{"User-Agent": "Codex"}, {"Authorization": "other"}, {"x-test": "a\r\nb"}]:
        with pytest.raises(ValueError):
            validate_headers(invalid)


@pytest.mark.parametrize("code,category", [(400,"unsupported_parameter"),(401,"invalid_api_key"),(403,"permission_denied"),(404,"unsupported_endpoint"),(429,"rate_limit"),(500,"server_error"),(503,"server_error"),(302,"redirect_blocked")])
def test_error_diagnostics_redacted_no_inference_retry(code, category):
    err = urllib.error.HTTPError("https://example.test", code, "oops", {}, io.BytesIO(b'{"error":"echo synthetic-secret"}'))
    t = Mock(side_effect=err)
    c = OpenAICompatible(ProviderSettings(model="test", retries=1), "synthetic-secret", t)
    with pytest.raises(ProviderError) as caught:
        c.test_connection()
    assert caught.value.category == category and "synthetic-secret" not in str(caught.value)
    assert t.call_count == 1


def test_tls_and_timeout_messages():
    for exception, category in [(urllib.error.URLError(ssl.SSLError("secret")), "tls_error"), (TimeoutError(), "timeout")]:
        with pytest.raises(ProviderError) as caught:
            OpenAICompatible(ProviderSettings(model="test"), "not-real", Mock(side_effect=exception)).test_connection()
        assert caught.value.category == category
        if category == "timeout":
            assert "billed" in str(caught.value)


def test_fenced_json_and_truncated_json():
    p = payload()
    assert validate_response("```json\n" + json.dumps(response(p)) + "\n```", p)["summary"]
    with pytest.raises(Exception):
        validate_response(json.dumps(response(p))[:-5], p)


def test_responses_sse_completed_and_truncated():
    event = 'data: ' + json.dumps({"type": "response.completed", "response": responses()}) + '\n\n'
    s = ProviderSettings(model="test", api_protocol="responses", stream=True)
    t = Mock(return_value=io.BytesIO(event.encode()))
    assert OpenAICompatible(s, "not-real", t).test_connection()["status"] == "Connection successful"
    with pytest.raises(ProviderError):
        OpenAICompatible(s, "not-real", Mock(return_value=io.BytesIO(b'data: {"type":"response.created"}\n\n'))).test_connection()


def test_chat_sse_and_incomplete_refusal():
    s=ProviderSettings(model="test",stream=True)
    events=[{"choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":None}]},
            {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}]
    raw="".join("data: "+json.dumps(event)+"\n\n" for event in events)+"data: [DONE]\n\n"
    assert OpenAICompatible(s,"not-real",Mock(return_value=io.BytesIO(raw.encode()))).test_connection()["status"]=="Connection successful"
    for data in [{"choices":[{"message":{"refusal":"No"}}]}, {"choices":[{"message":{"content":"truncated"},"finish_reason":"length"}]}]:
        with pytest.raises(ProviderError):
            OpenAICompatible(ProviderSettings(model="test"),"not-real",Mock(return_value=http(data))).test_connection()


def test_repeated_endpoint_normalization_and_model_not_found():
    assert endpoint_url("https://example.test/v1/responses/responses","responses")=="https://example.test/v1/responses"
    with pytest.raises(ValueError):ProviderSettings(base_url="https://example.test/v1/v1",model="test").validate()
    error=urllib.error.HTTPError("https://example.test",404,"failure",{},io.BytesIO(b'{"error":{"code":"model_not_found"}}'))
    with pytest.raises(ProviderError) as caught:OpenAICompatible(ProviderSettings(model="test"),"not-real",Mock(side_effect=error)).test_connection()
    assert caught.value.category=="model_not_found"


@pytest.mark.parametrize("data", [{"choices":[]}, {"status":"incomplete","output":[]}])
def test_invalid_content_retains_known_http_status(data):
    protocol="responses" if "status" in data else "chat_completions"
    with pytest.raises(ProviderError) as caught:
        OpenAICompatible(ProviderSettings(model="test",api_protocol=protocol),"not-real",Mock(return_value=http(data))).test_connection()
    assert caught.value.http_status==200 and caught.value.endpoint.endswith("responses" if protocol=="responses" else "chat/completions")


def test_reference_uniqueness_checked_locally_not_required_from_wire_schema():
    from secure_wave.ai.provider import ResponsesAdapter
    p=payload();s=ProviderSettings(model="test",api_protocol="responses",response_format="json_schema")
    wire=ResponsesAdapter.body(s,"instructions","data",p["response_schema"])
    assert "uniqueItems" not in json.dumps(wire["text"]["format"]["schema"])
    result=response(p)
    result["recommendations"]=[{"text":"Synthetic suggestion","rule_ids":["WIFI-OPEN-001","WIFI-OPEN-001"],"evidence_ids":[],"source_ids":[]}]
    with pytest.raises(Exception):validate_response(json.dumps(result),p)
