"""Run a synthetic compact example through a trusted local provider factory."""
import argparse
from copy import deepcopy
from importlib import import_module
import json
from pathlib import Path

import jsonschema

from ai_core.analyzer import configure_analyzer, get_analyzer
from knowledge_base.retriever import retrieve_knowledge
from processing.validate_ai_output import validate_ai_output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("example", type=Path)
    parser.add_argument("--provider", help="trusted module:factory (no arguments)")
    args = parser.parse_args()
    evidence = json.loads(args.example.read_text(encoding="utf-8"))
    schema = Path(__file__).resolve().parents[1] / "contracts/compact_input.schema.json"
    jsonschema.validate(evidence, json.loads(schema.read_text(encoding="utf-8")))
    if evidence.get("provenance") != "synthetic":
        parser.error("Use a synthetic compact example")
    knowledge = retrieve_knowledge(evidence)
    if args.provider:
        module, factory = args.provider.split(":")
        configure_analyzer(getattr(import_module(module), factory)())
    result = get_analyzer().analyze(deepcopy(evidence), deepcopy(knowledge))
    validate_ai_output(result, evidence, knowledge)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
