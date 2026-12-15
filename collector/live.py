"""Bounded beacon-only capture, with a privileged monitor lease and shared reader."""
from __future__ import annotations

from contextlib import ExitStack
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import threading
import time

from collector.linux import discover_adapters, normalize_frequency_mhz
from collector.reader import tool

HELPER = Path("/usr/local/lib/secure-wave/linux_monitor_helper.py")


def capture_args(interface, bssid, duration, path):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", bssid):
        raise ValueError("Invalid target BSSID")
    if not isinstance(duration, int) or not 1 <= duration <= 300:
        raise ValueError("Capture duration must be 1–300 seconds")
    return [tool("dumpcap"), "-i", interface, "-p", "-y", "IEEE802_11_RADIO",
            "-f", f"type mgt subtype beacon and wlan addr3 {bssid.lower()}",
            "-s", "4096", "-a", f"duration:{duration}", "-a", "filesize:16384",
            "-c", "20000", "-w", str(path)]


def stop_process(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


class LiveCapture:
    def __init__(self):
        self.stop = threading.Event()
        self.active = False

    def run(self, adapter, target, duration, path, cancel, report=lambda text: None):
        if self.active:
            raise RuntimeError("Capture already in progress")
        args = capture_args(adapter["id"], target.bssid, duration, path)
        current = next((a for a in discover_adapters(cancel) if a["id"] == adapter["id"]), None)
        if not current or any(current[key] != adapter[key] for key in ("device_path", "phy")) or (
            current.get("mac") != adapter.get("mac")
        ):
            raise ValueError("Adapter removed or changed; refresh adapter selection")
        if current["bus"] != "USB" or not current["monitor_supported"]:
            raise ValueError("Select a USB adapter with monitor capability")
        try:
            frequency = normalize_frequency_mhz(target.metadata.get("frequency_mhz"))
        except ValueError:
            raise ValueError("Target frequency unsupported; refresh scan or select another adapter") from None
        if frequency not in {c["frequency_mhz"] for c in current["channels"]}:
            raise ValueError("Target frequency unsupported; refresh scan or select another adapter")
        if target.interface_id != adapter["id"]:
            raise ValueError("Target was scanned on another adapter; scan again")
        if not HELPER.is_file() or HELPER.stat().st_uid != 0 or HELPER.stat().st_mode & 0o022:
            raise PermissionError("Install the root-owned monitor helper with scripts/setup_ubuntu.sh")
        # Exclusive creation prevents overwriting a previous local capture.
        path = Path(path)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        self.active = True
        self.stop.clear()
        lease = proc = None
        resources = ExitStack()
        ready, restored = threading.Event(), threading.Event()
        try:
            errors = resources.enter_context(tempfile.TemporaryFile())
            capture_errors = resources.enter_context(tempfile.TemporaryFile())
            report("Authorizing monitor mode on the selected USB adapter")
            lease = subprocess.Popen([tool("pkexec"), "/usr/bin/python3", "-I", str(HELPER),
                                      adapter["id"], str(frequency), str(duration)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
            def monitor_messages():
                for line in lease.stdout:
                    if line.strip() == b"READY":
                        ready.set()
                    elif line.strip() == b"RESTORED":
                        restored.set()
            threading.Thread(target=monitor_messages, daemon=True).start()
            deadline = time.monotonic() + 60
            while lease.poll() is None and time.monotonic() < deadline:
                if cancel.is_set() or self.stop.is_set():
                    raise InterruptedError("Capture cancelled before monitor setup completed")
                if ready.is_set():
                    break
                time.sleep(.1)
            if not ready.is_set():
                errors.seek(0)
                raise RuntimeError("Monitor setup failed or authorization timed out: " + errors.read().decode("utf-8", "replace"))
            report("CAPTURING: passive target beacons only")
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=capture_errors)
            start = time.monotonic()
            interrupted = False
            try:
                while proc.poll() is None:
                    elapsed = time.monotonic() - start
                    report(f"CAPTURING: {elapsed:.0f}/{duration}s; file {path.stat().st_size} bytes (frame count after processing)")
                    if cancel.is_set() or self.stop.is_set():
                        interrupted = True
                        break
                    if lease.poll() is not None:
                        raise RuntimeError("Monitor lease ended early or adapter was removed")
                    if elapsed > duration + 10:
                        raise TimeoutError("Capture process exceeded time limit")
                    time.sleep(.25)
            finally:
                stop_process(proc)
            if cancel.is_set():
                raise InterruptedError("Capture cancelled; local partial file retained, no evidence published")
            if proc.returncode and not interrupted:
                capture_errors.seek(0)
                raise RuntimeError("dumpcap failed: " + capture_errors.read(8000).decode("utf-8", "replace"))
            report("Capture ended; restoring adapter before validating frame evidence")
            return path
        finally:
            try:
                if lease is not None:
                    # EOF also releases the lease after a GUI process crash.
                    lease.stdin.close()
                    try:
                        lease.wait(timeout=100)
                    except subprocess.TimeoutExpired:
                        raise RuntimeError("Monitor helper did not finish restoration; inspect adapter on Ubuntu")
                    if lease.returncode:
                        errors.seek(0)
                        raise RuntimeError("Monitor setup/restoration failed: " + errors.read(8000).decode("utf-8", "replace"))
                    if ready.is_set() and not restored.wait(timeout=1):
                        raise RuntimeError("Adapter restoration was not acknowledged; inspect adapter state")
            finally:
                if lease is not None and lease.poll() is not None:
                    lease.stdout.close()
                resources.close()
                self.active = False
