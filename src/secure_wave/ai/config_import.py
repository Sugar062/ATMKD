"""Explicit, bounded TOML import. Does not search for or modify configuration files."""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
import tomllib

from secure_wave.ai.provider import ProviderSettings, validate_headers


def read_config(path: str) -> dict:
    file = Path(path)
    if not 0 < file.stat().st_size <= 65536:
        raise ValueError("Select a non-empty TOML file of at most 64 KB.")
    try:
        data = tomllib.loads(file.read_text(encoding="utf-8-sig"))
    except (ValueError, UnicodeError):
        # TOML errors may echo a secret line: return a safe fixed message.
        raise ValueError("Invalid TOML configuration. Check syntax locally; no file was modified.") from None
    providers = data.get("model_providers", {})
    if not isinstance(providers, dict) or not providers or len(providers) > 50:
        raise ValueError("No supported model_providers tables found.")
    providers={k:v for k,v in providers.items() if isinstance(v,dict)}
    if not providers:raise ValueError("No supported provider tables found.")
    return {"model": str(data.get("model", "")), "selected": str(data.get("model_provider", "")),
            "providers": providers}


def import_provider(config: dict, provider_id: str) -> dict:
    provider = config["providers"][provider_id]
    wire = provider.get("wire_api", "chat")
    if wire not in {"chat", "chat_completions", "responses"}:
        raise ValueError("The selected provider uses an unsupported wire_api.")
    headers = validate_headers(provider.get("http_headers", {}))
    settings = ProviderSettings(name=str(provider.get("name", provider_id)),
        api_protocol="responses" if wire == "responses" else "chat_completions",
        base_url=str(provider.get("base_url", "")), model=config["model"],
        model_catalog_url=str(provider.get("model_catalog_url", "")),
        custom_header_names=list(headers), custom_headers_confirmed=False)
    settings.validate(require_model=False)
    token = provider.get("experimental_bearer_token", "")
    if not isinstance(token, str) or len(token) > 2000 or any(c in token for c in "\r\n"):
        raise ValueError("Invalid imported bearer token.")
    return {"settings": asdict(settings), "key": token, "headers": headers,
            "preview": {"Selected provider": provider_id, "Provider name": settings.name,
                "API protocol": settings.api_protocol, "Base URL": settings.base_url,
                "Model catalog URL": settings.model_catalog_url or "Default /models",
                "Model ID": settings.model or "Enter manually", "API key": "******** (present)" if token else "Not imported",
                "Custom headers": ", ".join(name + ": ********" for name in headers) or "None",
                "Notice": "Only relevant fields were read. Headers require separate permission confirmation. No request has been sent."}}
