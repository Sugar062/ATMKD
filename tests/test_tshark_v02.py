"""Mocked TShark adapter contract, not a claim that a real capture was decoded."""
import json
import pytest

from secure_wave.collectors.tshark_extractor import FIELDS
from secure_wave.importers.metadata import preview_file


def test_optional_tshark_missing(tmp_path, monkeypatch):
    path = tmp_path / "synthetic.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    monkeypatch.setattr("secure_wave.collectors.tshark_extractor.tool_path", lambda _: None)
    with pytest.raises(RuntimeError, match="not installed"):
        preview_file(str(path))


def test_mocked_rsn_extraction_and_ethernet_no_metadata(tmp_path, monkeypatch):
    path = tmp_path / "synthetic.pcapng"
    path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)
    monkeypatch.setattr("secure_wave.collectors.tshark_extractor.tool_path", lambda _: "synthetic-tshark")
    def execute(args, **kwargs):
        if "-G" in args:
            return "\n".join("F\tName\t" + f for f in FIELDS)
        return json.dumps([{"_source": {"layers": {"wlan.bssid": ["00:11:22:33:44:55"], "frame.time_epoch": ["1700000000"],
                          "wlan.rsn.akms.type": ["8"], "wlan.rsn.pcs.type": ["4"], "wlan.rsn.gcs.type": ["4"],
                          "wlan.rsn.akms.oui": ["00:0f:ac"], "wlan.rsn.pcs.oui": ["00:0f:ac"], "wlan.rsn.gcs.oui": ["00:0f:ac"],
                          "wlan.rsn.capabilities.mfpc": ["1"], "wlan.rsn.capabilities.mfpr": ["1"]}}}])
    monkeypatch.setattr("secure_wave.collectors.tshark_extractor.execute", execute)
    rows = preview_file(str(path))
    assert next(r for r in rows if r["field_name"] == "protocol")["value"] == "WPA3-Personal"
    assert next(r for r in rows if r["field_name"] == "pmf_required")["value"] is True
    monkeypatch.setattr("secure_wave.collectors.tshark_extractor.execute", lambda args, **kwargs: execute(args, **kwargs) if "-G" in args else "[]")
    with pytest.raises(ValueError, match="Ethernet"):
        preview_file(str(path))
