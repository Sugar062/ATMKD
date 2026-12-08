"""Fetch an explicit reference manifest and retain local, attributable snapshots."""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import gzip
import json
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path


class ReadableHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.skip += 1
        if tag in {"p", "div", "h1", "h2", "h3", "li", "tr", "br"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.skip = max(0, self.skip - 1)

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def fetch(item: dict, directory: Path) -> dict:
    record = {**item, "accessed_at": datetime.now(timezone.utc).isoformat()}
    try:
        request = urllib.request.Request(item["url"], headers={"User-Agent": "Mozilla/5.0 (academic reference review)", "Accept-Encoding": "identity"})
        with urllib.request.urlopen(request, timeout=25) as response:
            content = response.read(20 * 1024 * 1024 + 1)
            if len(content) > 20 * 1024 * 1024:
                raise ValueError("Reference exceeds 20 MiB limit")
            if content.startswith(b"\x1f\x8b"):
                # Bound decompression as well as the downloaded representation.
                import io
                with gzip.GzipFile(fileobj=io.BytesIO(content)) as compressed:
                    content = compressed.read(20 * 1024 * 1024 + 1)
                if len(content) > 20 * 1024 * 1024:
                    raise ValueError("Decompressed reference exceeds 20 MiB limit")
            record.update(http_status=response.status, resolved_url=response.url, sha256=hashlib.sha256(content).hexdigest())
        is_pdf = content.startswith(b"%PDF")
        raw_path = directory / (item["id"] + (".pdf" if is_pdf else ".html"))
        raw_path.write_bytes(content)
        if is_pdf:
            from pypdf import PdfReader
            reader = PdfReader(raw_path)
            body = "\n\n".join(f"=== PDF PAGE {i} ===\n{page.extract_text() or ''}" for i, page in enumerate(reader.pages, 1))
            record["pages"] = len(reader.pages)
        else:
            parser = ReadableHTML()
            parser.feed(content.decode("utf-8", errors="replace"))
            body = "\n".join(line.strip() for line in "".join(parser.parts).splitlines() if line.strip())
        (directory / (item["id"] + ".txt")).write_text(body, encoding="utf-8")
        record.update(status="fetched_not_yet_reviewed", characters=len(body))
    except Exception as exc:
        record.update(status="unavailable", error=f"{type(exc).__name__}: {exc}")
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output", type=Path, default=Path(".local/external"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    sources = json.loads(args.manifest.read_text(encoding="utf-8"))
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        receipts = list(pool.map(lambda item: fetch(item, args.output), sources))
    (args.output / "receipts.json").write_text(json.dumps(receipts, ensure_ascii=False, indent=2), encoding="utf-8")
    for row in receipts:
        print(row["id"], row["status"], row.get("characters", row.get("error")))
