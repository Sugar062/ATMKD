"""Run a synthetic compact example through a trusted local provider factory."""
import argparse
from copy import deepcopy
from importlib import import_module
import json
from pathlib import Path
import sys

import jsonschema

from ai_core.analyzer import configure_analyzer, get_analyzer
from ai_core.providers.qwen import configure_default
from knowledge_base.retriever import retrieve_knowledge
from processing.validate_ai_output import validate_ai_output


def load_example(path: Path) -> dict:
    if path.name.casefold() == "ground_truth.json":
        raise ValueError("The evaluation rubric cannot be sent to a provider")
    evidence = json.loads(path.read_text(encoding="utf-8"))
    schema = Path(__file__).resolve().parents[1] / "contracts/compact_input.schema.json"
    jsonschema.validate(evidence, json.loads(schema.read_text(encoding="utf-8")))
    if evidence.get("provenance") != "synthetic":
        raise ValueError("Use a synthetic compact example")
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("example", type=Path)
    parser.add_argument("--provider", help="trusted module:factory (no arguments)")
    parser.add_argument("--no-knowledge", action="store_true")
    parser.add_argument("--metrics", action="store_true", help="print runtime metrics to stderr")
    args = parser.parse_args()
    try:
        evidence = load_example(args.example)
    except (OSError, ValueError, jsonschema.ValidationError) as exc:
        parser.error(str(exc))
    knowledge = retrieve_knowledge(evidence, enabled=not args.no_knowledge)
    if args.provider:
        module, factory = args.provider.split(":")
        configure_analyzer(getattr(import_module(module), factory)())
    else:
        configure_default()
    result = get_analyzer().analyze(deepcopy(evidence), deepcopy(knowledge))
    validate_ai_output(result, evidence, knowledge)
    print(json.dumps(result, indent=2))
    if args.metrics:
        print(json.dumps(getattr(get_analyzer(), "metrics", {})), file=sys.stderr)
    return int(result["analysis_status"] == "error")


if __name__ == "__main__":
    sys.exit(main())
