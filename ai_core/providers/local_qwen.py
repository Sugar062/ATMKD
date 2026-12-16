"""Local Transformers/PEFT analyzer for a Qwen base model plus LoRA adapter."""
from __future__ import annotations

import json
import os
from pathlib import Path

from ai_core.egress import validate_capture_egress
from ai_core.input import schema, validate_ai_input
from ai_core.interface import AIAnalyzer
from ai_core.prompt import SYSTEM
from knowledge_base.retriever import retrieve_knowledge
from processing.validate_ai_output import validate_ai_output

TRAINED_FIELDS = {"security_protocol", "wpa_version", "wpa_pairwise_ciphers", "wpa_group_cipher",
                  "akm_suites", "pairwise_ciphers", "group_cipher", "pmf_capable", "pmf_required",
                  "wps_advertisement", "privacy", "rsn_version"}
SHORT_KNOWLEDGE = {
    "wifi.pmf": "PMF capability and requirement are distinct advertised RSN bits. Optional PMF limits robust management-frame protection when applicable. Do not infer client use or attacks.",
    "wifi.wps": "Decoded WPS attributes establish advertisement only. They do not establish registrar state, PIN state, exploitability or disabled WPS.",
    "wifi.wpa": "WPA/TKIP are legacy suites. Report only decoded values and assess the applicable advertised profile.",
    "wifi.cipher": "Use only decoded cipher selectors. Legacy WEP/TKIP is a serious protection concern when directly advertised.",
    "wifi.akm": "AKM suites describe advertised authentication options, not credential quality or successful client negotiation.",
    "assessment.risk_uncertainty": "Risk depends on supported configuration findings and stated scope. Use INSUFFICIENT_EVIDENCE when evidence does not support a rating.",
    "evidence.passive_capture": "Passive advertisements describe the AP only. They do not prove client negotiation, credential quality, WPS PIN state, firmware, or attacks.",
}


def training_compatible_payload(evidence: dict, knowledge: list[dict]) -> dict:
    """Project the app envelope to the advertisement-only shape used for QLoRA."""
    context = evidence.get("assessment_context", {})
    if (context.get("scope") != "advertisement_only" or evidence.get("connected")
            or evidence.get("observations", {}).get("connection_events")
            or context.get("capture_profile") == "advanced_passive"):
        raise ValueError("This QLoRA adapter was trained for advertisement-only assessments. Advanced Passive events and Connected evidence require a separately trained adapter; use the configured OpenAI-compatible provider for those profiles.")
    variants = []
    knowledge_ids = {"evidence.passive_capture", "assessment.risk_uncertainty"}
    for variant in evidence.get("advertised_security", []):
        source_features = variant.get("features", {})
        features = {key: value for key, value in source_features.items() if key in TRAINED_FIELDS}
        variants.append({"evidence_id": variant["evidence_id"], "features": features})
        known = {key for key, value in source_features.items()
                 if value.get("status") == "known" and value.get("value") is not None}
        if known & {"pmf_capable", "pmf_required"}: knowledge_ids.add("wifi.pmf")
        if "wps_advertisement" in known: knowledge_ids.add("wifi.wps")
        if known & {"wpa_version", "wpa_pairwise_ciphers", "wpa_group_cipher"}: knowledge_ids.add("wifi.wpa")
        if "akm_suites" in known: knowledge_ids.add("wifi.akm")
        if known & {"pairwise_ciphers", "group_cipher"}: knowledge_ids.add("wifi.cipher")
    catalog = {item["knowledge_id"]: item for item in knowledge}
    missing = knowledge_ids - catalog.keys()
    if missing:
        raise ValueError("Required trusted Knowledge is missing for the QLoRA prompt: " + ", ".join(sorted(missing)))
    short_knowledge = [{"knowledge_id": key, "topic": catalog[key]["topic"],
                       "content": SHORT_KNOWLEDGE.get(key, catalog[key]["content"][:320]),
                       "sources": [{"id": source["id"]} for source in catalog[key]["sources"]]}
                      for key in sorted(knowledge_ids)]
    methodology = context.get("methodology", {})
    return {"evidence": {"assessment_id": evidence["assessment_id"], "scope": "advertised_wifi",
                          "advertised_security": variants,
                          "conflicting_evidence": bool(evidence.get("conflicting_evidence"))},
            "knowledge": short_knowledge,
            "methodology": {"version": methodology.get("version"),
                            "risk_levels": methodology.get("risk_levels", {}),
                            "abstention": methodology.get("abstention", "")}}


class LocalQwenAnalyzer(AIAnalyzer):
    """Load the configured local checkpoint and adapter on first analysis."""

    def __init__(self, base_model: str | Path, adapter: str | Path, *, max_new_tokens: int = 1024,
                 prompt_mode: str = "training_compatible"):
        self.base_model = str(base_model)
        self.adapter = str(adapter)
        self.max_new_tokens = int(max_new_tokens)
        if prompt_mode not in {"full_envelope", "training_compatible"}:
            raise ValueError("prompt_mode must be full_envelope or training_compatible")
        self.prompt_mode = prompt_mode
        if not self.base_model or not self.adapter:
            raise ValueError("Set SECURE_WAVE_QWEN_BASE_MODEL and SECURE_WAVE_QWEN_ADAPTER first.")
        if self.max_new_tokens < 128 or self.max_new_tokens > 8192:
            raise ValueError("SECURE_WAVE_QWEN_MAX_NEW_TOKENS must be between 128 and 8192.")
        if Path(self.base_model).exists() is False and "/" not in self.base_model:
            raise ValueError(f"Qwen base model path does not exist: {self.base_model}")
        if not Path(self.adapter).is_dir():
            raise ValueError(f"Qwen LoRA adapter directory does not exist: {self.adapter}")
        self._model = None
        self._tokenizer = None
        self.last_raw_output = None
        self.last_input_tokens = 0
        self.last_output_tokens = 0
        self.last_json_valid = False
        self.last_contract_valid = False

    @classmethod
    def from_environment(cls):
        return cls(os.environ.get("SECURE_WAVE_QWEN_BASE_MODEL", ""),
                   os.environ.get("SECURE_WAVE_QWEN_ADAPTER", ""),
                   max_new_tokens=int(os.environ.get("SECURE_WAVE_QWEN_MAX_NEW_TOKENS", "1024")))

    def _load(self):
        if self._model is not None:
            return
        try:
            import torch
            from peft import PeftModel
            from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
        except ImportError as exc:
            raise RuntimeError("Local Qwen dependencies are missing. Install requirements-ai-local.txt in the active environment.") from exc
        if not torch.cuda.is_available():
            raise RuntimeError("Local Qwen QLoRA requires a CUDA GPU; no CUDA device is available.")
        if not torch.cuda.is_bf16_supported():
            raise RuntimeError("Local Qwen QLoRA was trained for BF16 CUDA inference, but this GPU does not support BF16.")
        try:
            quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                       bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch.bfloat16)
            tokenizer = AutoTokenizer.from_pretrained(self.base_model, local_files_only=True)
            if tokenizer.pad_token_id is None:
                tokenizer.pad_token = tokenizer.eos_token
            model = AutoModelForCausalLM.from_pretrained(
                self.base_model, local_files_only=True, torch_dtype=torch.bfloat16,
                device_map={"": 0}, attn_implementation="sdpa", quantization_config=quant)
            self._tokenizer = tokenizer
            self._model = PeftModel.from_pretrained(model, self.adapter, local_files_only=True)
            self._model.eval()
        except Exception as exc:
            raise RuntimeError(f"Could not load local Qwen base model or LoRA adapter: {exc}") from exc

    def analyze(self, evidence: dict, knowledge: list[dict]) -> dict:
        payload = {"evidence": evidence, "knowledge": knowledge}
        validate_ai_input(payload, require_context=True)
        validate_capture_egress(evidence)
        if knowledge != retrieve_knowledge(evidence):
            raise ValueError("Review and refresh trusted Knowledge before submitting")
        model_payload = (payload if self.prompt_mode == "full_envelope"
                         else training_compatible_payload(evidence, knowledge))
        self._load()
        try:
            prompt = self._tokenizer.apply_chat_template(
                [{"role": "system", "content": SYSTEM},
                 {"role": "user", "content": json.dumps(model_payload, ensure_ascii=False, separators=(",", ":"))}],
                tokenize=True, add_generation_prompt=True, enable_thinking=False)
            import torch
            input_ids = torch.tensor([prompt], dtype=torch.long, device="cuda")
            with torch.inference_mode():
                generated = self._model.generate(
                    input_ids=input_ids, attention_mask=torch.ones_like(input_ids),
                    max_new_tokens=self.max_new_tokens, do_sample=False, use_cache=True,
                    pad_token_id=self._tokenizer.pad_token_id, eos_token_id=self._tokenizer.eos_token_id)
            raw = self._tokenizer.decode(generated[0, input_ids.shape[1]:], skip_special_tokens=True)
        except Exception as exc:
            raise RuntimeError(f"Local Qwen inference failed: {exc}") from exc
        self.last_raw_output = raw
        self.last_input_tokens = int(input_ids.shape[1])
        self.last_output_tokens = int(generated.shape[1] - input_ids.shape[1])
        self.last_json_valid = False
        self.last_contract_valid = False
        text = raw.strip()
        if "</think>" in text:
            text = text.split("</think>", 1)[1].strip()
        if text.startswith("```json"):
            text = text[7:].split("```", 1)[0].strip()
        try:
            result = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Local Qwen returned invalid or truncated JSON ({exc.msg}, character {exc.pos}; {generated.shape[1] - input_ids.shape[1]} generated tokens).") from exc
        self.last_json_valid = True
        try:
            validate_ai_output(result, evidence, knowledge)
        except Exception as exc:
            if hasattr(exc, "validator"):
                validation_error = exc
                if exc.validator == "oneOf" and exc.context:
                    try:
                        from jsonschema.exceptions import best_match
                        validation_error = best_match(exc.context) or exc
                    except ImportError:
                        pass
                detail = (f"schema constraint `{validation_error.validator}` at "
                          f"`{list(validation_error.absolute_path)}`: "
                          f"{validation_error.message[:180]}")
            else:
                detail = str(exc).replace("\n", " ")[:240]
            raise ValueError(f"Local Qwen output failed the existing AI output contract validator ({detail}).") from exc
        self.last_contract_valid = True
        if result.get("analysis_status") == "completed" and result.get("assessment_id") != evidence["assessment_id"]:
            raise ValueError("Local Qwen output Assessment ID does not match the saved evidence.")
        return result
