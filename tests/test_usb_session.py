"""USB ownership behavior without touching a real interface."""
from concurrent.futures import ThreadPoolExecutor
import subprocess
import sys

import pytest

from collector.usb_session import exclusive_usb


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
