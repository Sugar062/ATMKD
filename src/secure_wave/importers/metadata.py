"""CSV/JSON bounded imports. Router backups and secret fields are rejected."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from secure_wave.normalization.evidence import FIELDS, MAC, make_evidence, valid_time


def preview_file(path: str, mapping: dict | None = None) -> list[dict]:
    file = Path(path)
    if not 0 < file.stat().st_size <= 10_000_000:
        raise ValueError("Import must be non-empty and at most 10 MB")
    if file.suffix.lower() in {".pcap", ".pcapng"}:
        from secure_wave.collectors.tshark_extractor import extract_capture
        return extract_capture(file)
    text = file.read_text(encoding="utf-8-sig")
    if file.suffix.lower() == ".json":
        rows = json.loads(text)
        if not isinstance(rows, list):
            raise ValueError("JSON must contain a list of metadata rows")
    elif file.suffix.lower() == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        mapping = mapping or {k: k for k in ("bssid", "field_name", "value", "observed_at", "information_basis")}
        if set(mapping) != {"bssid", "field_name", "value", "observed_at", "information_basis"}:
            raise ValueError("Map all five supported columns")
        if not reader.fieldnames or set(reader.fieldnames) != set(mapping.values()):
            raise ValueError("CSV must contain only the five mapped metadata columns; remove all sensitive data")
        rows = [{k: row.get(column) for k, column in mapping.items()} for row in reader]
    else:
        raise ValueError("Supported formats: CSV, JSON, PCAP, PCAPNG")
    if not rows or len(rows) > 1000:
        raise ValueError("Import must contain 1 to 1000 rows")
    expected = {"bssid", "field_name", "value", "observed_at", "information_basis"}
    for row in rows:
        if not isinstance(row, dict) or set(row) != expected:
            raise ValueError("Each metadata row must contain exactly the five documented fields")
        if row["field_name"] not in FIELDS or row["information_basis"] not in {"observed", "reported"}:
            raise ValueError("Unknown evidence field or information basis")
        row["bssid"] = str(row["bssid"]).upper().replace("-", ":")
        if not MAC.fullmatch(row["bssid"]):
            raise ValueError("Each imported row needs a valid target BSSID")
        valid_time(row["observed_at"])
        # Validate before the preview; do not preserve arbitrary untrusted raw exports.
        make_evidence("preview", row["field_name"], row["value"], observed_at=row["observed_at"])
    return rows


def import_evidence(rows: list[dict], snapshot: dict, *, confirmed: bool) -> list[dict]:
    if not confirmed:
        raise PermissionError("Preview and confirm the target and observation time before import")
    if snapshot["assessment_mode"] != "advanced":
        raise ValueError("Imported metadata uses Advanced Assessment")
    bssid = snapshot["target"]["bssid"]
    if not bssid:
        raise ValueError("Select a target BSSID before importing evidence")
    if any(row["bssid"] != bssid for row in rows):
        raise ValueError("Import includes another BSSID; select only rows for the target")
    return [make_evidence(snapshot["target"]["target_id"], r["field_name"], r["value"],
                          source="imported", tool="Offline metadata import", observed_at=r["observed_at"],
                          basis=r["information_basis"]) for r in rows]
