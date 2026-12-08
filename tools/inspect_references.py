"""Inventory supplied PDFs and extract page-labelled text locally (no upload)."""
from __future__ import annotations

import argparse
import hashlib
import json
import zipfile
from pathlib import Path

from pypdf import PdfReader


def inspect(course_dir: Path, downloads_dir: Path, output: Path) -> None:
    """Verify readability and archive consistency without changing originals."""
    output.mkdir(parents=True, exist_ok=True)
    archive = course_dir / "lt_atmkd.zip"
    zip_members = {}
    with zipfile.ZipFile(archive) as bundle:
        bad = bundle.testzip()
        if bad:
            raise ValueError(f"ZIP integrity failure: {bad}")
        for member in bundle.infolist():
            if not member.is_dir():
                zip_members[Path(member.filename).name] = hashlib.sha256(bundle.read(member)).hexdigest()
    paths = sorted(course_dir.glob("*.pdf")) + [
        downloads_dir / "734702401-A-Comprehensive-survey-of-WiFi-Analyzer-Tools.pdf",
        downloads_dir / "959281341-cns-lab.pdf",
    ]
    records = []
    for index, path in enumerate(paths, 1):
        item = {"id": f"LOCAL-{index:02}", "filename": path.name, "path": str(path)}
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            reader = PdfReader(path)
            pages = [page.extract_text() or "" for page in reader.pages]
            text_path = output / f"{path.stem}.txt"
            text_path.write_text("\n\n".join(f"=== PDF PAGE {i} ===\n{t}" for i, t in enumerate(pages, 1)), encoding="utf-8")
            item.update(size_bytes=path.stat().st_size, sha256=digest, pages=len(pages),
                        encrypted=reader.is_encrypted, metadata={str(k): str(v) for k, v in (reader.metadata or {}).items()},
                        zip_match=(digest == zip_members[path.name]) if path.name in zip_members else None,
                        text_characters=sum(map(len, pages)),
                        low_text_pages=[i for i, t in enumerate(pages, 1) if len(t.strip()) < 40],
                        text_file=str(text_path), status="accessible_not_yet_reviewed")
        except Exception as exc:
            item.update(status="error", error=f"{type(exc).__name__}: {exc}")
        records.append(item)
    (output / "inventory.json").write_text(json.dumps({"zip_integrity": "passed", "zip_members": zip_members, "files": records}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps([{k: row.get(k) for k in ("id", "filename", "pages", "zip_match", "low_text_pages", "status")} for row in records], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--course", type=Path, required=True)
    parser.add_argument("--downloads", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path(".local/references"))
    args = parser.parse_args()
    inspect(args.course, args.downloads, args.output)
