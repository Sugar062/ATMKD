"""Paired local Qwen benchmark on synthetic Compact examples only."""
from __future__ import annotations

import argparse
from contextlib import closing
from http.client import HTTPConnection
import json
from pathlib import Path
from time import perf_counter

from ai_core.providers.qwen import QwenAnalyzer
from ai_core.providers.qwen_prompt import MODEL, prompt_parts, render_prompt
from knowledge_base.retriever import retrieve_knowledge
from processing.validate_ai_output import validate_ai_output
from scripts.check_provider import load_example

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "compact"


def local_tokenizer():
    """Use installed GGUF vocabulary and merges. Never fetch weights or tokenizer files."""
    from tokenizers import Regex, Tokenizer, models, pre_tokenizers

    with closing(HTTPConnection("127.0.0.1", 11434, timeout=30)) as conn:
        conn.request("POST", "/api/show", json.dumps({"model": MODEL, "verbose": True}),
                     {"Content-Type": "application/json"})
        with conn.getresponse() as response:
            metadata = json.load(response)["model_info"]
    tokens = metadata["tokenizer.ggml.tokens"]
    merges = [tuple(m.split(" ", 1)) for m in metadata["tokenizer.ggml.merges"]]
    tokenizer = Tokenizer(models.BPE({word: i for i, word in enumerate(tokens)}, merges))
    pattern = Regex(r"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+")
    tokenizer.pre_tokenizer = pre_tokenizers.Sequence([
        pre_tokenizers.Split(pattern, behavior="isolated"),
        pre_tokenizers.ByteLevel(add_prefix_space=False, use_regex=False),
    ])
    tokenizer.add_special_tokens([t for t in tokens if (t.startswith("<|") and t.endswith("|>"))
                                  or t in ("<think>", "</think>")])
    return tokenizer


def count_parts(tokenizer, evidence, knowledge, runtime_count):
    parts = prompt_parts(evidence, knowledge)
    count = len(tokenizer.encode(render_prompt(parts)).ids)
    if count != runtime_count:
        return {"unverified_total": count}
    return {key: len(tokenizer.encode(value).ids) for key, value in parts.items()}


def run_pair(analyzer, path, reverse=False, tokenizer=None):
    evidence = load_example(path)
    for enabled in ((True, False) if reverse else (False, True)):
        start = perf_counter()
        knowledge = retrieve_knowledge(evidence, enabled=enabled)
        result = analyzer.analyze(evidence, knowledge)
        validate_ai_output(result, evidence, knowledge)
        row = {"case": path.stem, "retrieval": enabled, "seconds": perf_counter() - start,
               "metrics": analyzer.metrics.copy(), "result": result}
        if tokenizer and "prompt_eval_count" in row["metrics"]:
            row["tokens"] = count_parts(tokenizer, evidence, knowledge, row["metrics"]["prompt_eval_count"])
        yield row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tokens", action="store_true", help="verify optional tokenizers counts against Ollama")
    parser.add_argument("--output", type=Path, default=Path(".local/qwen.jsonl"))
    args = parser.parse_args()
    tokenizer = local_tokenizer() if args.tokens else None
    analyzer = QwenAnalyzer()
    paths = sorted(p for p in EXAMPLES.glob("*.json") if p.name.casefold() != "ground_truth.json")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    errors = 0
    with args.output.open("x", encoding="utf-8") as output:
        for i, path in enumerate(paths):
            for row in run_pair(analyzer, path, reverse=i % 2 == 1, tokenizer=tokenizer):
                result = row["result"]
                print(json.dumps(row, ensure_ascii=False), file=output, flush=True)
                errors += result["analysis_status"] == "error"
                print(row["case"], "B" if row["retrieval"] else "A", result.get("overall_risk", result.get("error")),
                      round(row["seconds"], 2), row["metrics"].get("prompt_eval_count"),
                      row["metrics"].get("eval_count"), row.get("tokens", {}), flush=True)
    return int(errors > 0)


if __name__ == "__main__":
    raise SystemExit(main())
