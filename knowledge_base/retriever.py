"""Small deterministic topic retrieval. Matching selects context and assigns no risk."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def retrieve_knowledge(evidence: dict, enabled: bool = True, limit: int = 6) -> list[dict]:
    if not enabled:
        return []
    index = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))
    corpus = json.dumps(evidence, ensure_ascii=False).casefold()
    scores = []
    for item in index["knowledge"]:
        score = sum(1 for tag in item["tags"] if tag.casefold() in corpus)
        if score:
            topic = (ROOT / item["file"]).read_text(encoding="utf-8")
            scores.append((score, item["id"], {
                "knowledge_id": item["id"],
                "topic": item["topic"],
                "content": topic,
                "sources": item["sources"],
            }))
    return [row for _, _, row in sorted(scores, key=lambda row: (-row[0], row[1]))[:limit]]
