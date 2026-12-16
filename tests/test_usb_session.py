"""USB ownership behavior without touching a real interface."""
from concurrent.futures import ThreadPoolExecutor
import subprocess
import sys

import pytest

from collector.usb_session import ReceptionUnavailable, exclusive_usb


def acquire(interface):
    with exclusive_usb(interface):
        return interface


def test_capture_and_connected_share_one_exclusive_lease(tmp_path, monkeypatch):
    monkeypatch.setattr("collector.usb_session.lease_directory", lambda uid: tmp_path)
    with ThreadPoolExecutor() as pool:
        with exclusive_usb("wlxfirst"):
            # Standalone collector and Connected worker may acquire it again within
            # the workflow, but another GUI worker cannot start on the same USB.
            assert acquire("wlxfirst") == "wlxfirst"
            with pytest.raises(RuntimeError, match="another Assessment"):
                pool.submit(acquire, "wlxfirst").result()
            assert pool.submit(acquire, "wlxsecond").result() == "wlxsecond"
            foreign = subprocess.run(
                [sys.executable, "-c", "from pathlib import Path; from collector import usb_session as usb;"
                 f"usb.lease_directory = lambda uid: Path({str(tmp_path)!r}); exclusive_usb = usb.exclusive_usb;"
                 "exec('with exclusive_usb(\"wlxfirst\"):\\n    pass')"],
                capture_output=True, text=True, timeout=4,
            )
            assert foreign.returncode != 0 and "another Assessment" in foreign.stderr
        assert pool.submit(acquire, "wlxfirst").result() == "wlxfirst"


def test_cancelled_assessment_releases_lease(tmp_path, monkeypatch):
    monkeypatch.setattr("collector.usb_session.lease_directory", lambda uid: tmp_path)
    with pytest.raises(InterruptedError):
        with exclusive_usb("wlxcancel"):
            raise InterruptedError
    with ThreadPoolExecutor() as pool:
        assert pool.submit(acquire, "wlxcancel").result() == "wlxcancel"


def test_scanner_cannot_retune_adapter_owned_by_collector(tmp_path, monkeypatch):
    from unittest.mock import Mock
    from collector import linux

    monkeypatch.setattr("collector.usb_session.lease_directory", lambda uid: tmp_path)
    monkeypatch.setattr(linux, "discover_adapters", lambda cancel=None: [{"id": "wlxscan"}])
    execute = Mock(return_value="")
    monkeypatch.setattr(linux, "execute", execute)
    monkeypatch.setattr(linux, "tool", lambda name: name)
    with ThreadPoolExecutor() as pool:
        with exclusive_usb("wlxscan"):
            with pytest.raises(RuntimeError, match="another Assessment"):
                pool.submit(linux.scan, "wlxscan").result()
            execute.assert_not_called()
            # LiveCapture's preflight scan is reentrant within its own lease.
            assert linux.scan("wlxscan").access_points == []
        assert pool.submit(linux.scan, "wlxscan").result().access_points == []


def test_failed_scanner_releases_adapter(tmp_path, monkeypatch):
    from unittest.mock import Mock
    from collector import linux

    monkeypatch.setattr("collector.usb_session.lease_directory", lambda uid: tmp_path)
    monkeypatch.setattr(linux, "discover_adapters", lambda cancel=None: [{"id": "wlxscan"}])
    monkeypatch.setattr(linux, "tool", lambda name: name)
    monkeypatch.setattr(linux, "execute", Mock(side_effect=InterruptedError("cancelled")))
    with pytest.raises(InterruptedError):
        linux.scan("wlxscan")
    with ThreadPoolExecutor() as pool:
        assert pool.submit(acquire, "wlxscan").result() == "wlxscan"


@pytest.mark.parametrize("deltas,outcome", [
    ([0, 0, 0], "rx_silent"),
    ([0, 9, 0], "target_not_observed"),
    ([None, None, None], "rx_counter_unavailable"),
    ([0, -4, 0], "rx_counter_unavailable"),
    ([], "rx_counter_unavailable"),
])
def test_readiness_diagnostics_do_not_infer_driver_failure(deltas, outcome):
    failure = ReceptionUnavailable(deltas)
    assert failure.usb_reception == {"outcome": outcome, "rx_deltas": deltas}
    assert "NO_EVIDENCE" in str(failure) and "Main capture did not start" in str(failure)
    assert "driver failure" not in str(failure).lower()
