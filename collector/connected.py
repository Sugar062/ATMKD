"""Launch the Ubuntu NetworkManager worker without putting secrets in argv or logs."""
from dataclasses import dataclass, field
import json
from pathlib import Path
import subprocess
import time

from .connected_nm import failed
from .usb_session import exclusive_usb

WORKER = Path(__file__).with_name("connected_nm.py")
SYSTEM_PYTHON = "/usr/bin/python3"


@dataclass
class ConnectedRequest:
    secret: str = field(default="", repr=False)
    checks: tuple[dict, ...] = ()

    def take_secret(self):
        value = self.secret
        self.secret = ""
        return value


def connect_usb(adapter, ap, request, cancel):
    with exclusive_usb(adapter["id"]):
        return _connect_usb(adapter, ap, request, cancel)


def _connect_usb(adapter, ap, request, cancel):
    secret = request.take_secret()
    if cancel.is_set():
        raise InterruptedError("Connected Assessment cancelled")
    try:
        wire = json.dumps({"interface": adapter["id"], "device_path": adapter["device_path"],
                           "target": {"ssid": ap.ssid, "bssid": ap.bssid.lower(),
                                      "frequency": int(ap.metadata["frequency_mhz"]),
                                      "methods": ap.metadata.get("connected_methods", [])},
                           "secret": secret, "checks": request.checks}).encode()
        process = subprocess.Popen([SYSTEM_PYTHON, "-I", str(WORKER)], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"})
    except (KeyError, OSError, ValueError):
        return failed("worker_unavailable")
    finally:
        del secret
    deadline = time.monotonic() + 100
    try:
        while not cancel.is_set() and time.monotonic() < deadline:
            try:
                output, _ = process.communicate(input=wire, timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                wire = None
        else:
            process.terminate()
            try:
                process.communicate(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
            if cancel.is_set():
                raise InterruptedError("Connected Assessment cancelled; temporary connection closed")
            return failed("worker_timeout")
        if cancel.is_set():
            raise InterruptedError("Connected Assessment cancelled")
        if process.returncode:
            return failed("worker_unavailable")
        return json.loads(output)
    except InterruptedError:
        # InterruptedError is an OSError subclass. Preserve cancellation instead
        # of relabeling it as worker_unavailable after the child cleans up.
        raise
    except (OSError, ValueError):
        return failed("worker_unavailable")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
