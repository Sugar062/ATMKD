"""Bounded beacon-only capture, with a privileged monitor lease and shared reader."""
from __future__ import annotations

from contextlib import ExitStack
import logging
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import threading
import time

from collector.linux import normalize_frequency_mhz, scan
from collector.reader import tool

logger = logging.getLogger(__name__)
READINESS_SECONDS = 5
MAX_RESTARTS = 2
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
        if target.interface_id != adapter["id"] or adapter["bus"] != "USB":
            raise ValueError("Select a target scanned on this USB adapter")
        frequency = normalize_frequency_mhz(target.metadata.get("frequency_mhz"))
        if not HELPER.is_file() or HELPER.stat().st_uid != 0 or HELPER.stat().st_mode & 0o022:
            raise PermissionError("Install the root-owned monitor helper with scripts/setup_ubuntu.sh")
        # Exclusive creation prevents overwriting a previous local capture.
        path = Path(path)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        self.active = True
        self.stop.clear()
        try:
            report("Checking selected AP on the USB adapter")
            self._verify_target(adapter, target, frequency, cancel)
            self._capture_session(adapter, target, frequency, duration, args, path, cancel, report)
            return path
        finally:
            self.active = False

    def _verify_target(self, adapter, target, frequency, cancel):
        result = scan(adapter["id"], cancel)
        current = next(a for a in result.interfaces if a["id"] == adapter["id"])
        if any(current.get(key) != adapter.get(key) for key in ("device_path", "phy", "mac")):
            raise ValueError("Adapter removed or changed; refresh adapter selection")
        if current["bus"] != "USB" or not current["monitor_supported"]:
            raise ValueError("Select a USB adapter with monitor capability")
        if frequency not in {channel["frequency_mhz"] for channel in current["channels"]}:
            raise ValueError("Target frequency unsupported; refresh scan or select another adapter")
        ap = next((ap for ap in result.access_points if ap.bssid == target.bssid.lower()), None)
        if ap is None or ap.metadata["frequency_mhz"] != frequency:
            raise ValueError("Target missing or changed frequency in USB rescan; select it again")
        logger.info("USB rescan confirmed target on %s (%s, %s, %d MHz)",
                    current["id"], current["phy"], current.get("driver"), frequency)

    def _capture_session(self, adapter, target, frequency, duration, args, path, cancel, report):
        with ExitStack() as resources:
            errors = resources.enter_context(tempfile.TemporaryFile())
            probe_folder = resources.enter_context(tempfile.TemporaryDirectory(dir=path.parent))
            ready, managed, restored = threading.Event(), threading.Event(), threading.Event()
            report("Authorizing monitor mode on the selected USB adapter")
            lease = subprocess.Popen([tool("pkexec"), "/usr/bin/python3", "-I", str(HELPER), "--session-v2",
                                      adapter["id"], str(frequency), str(duration)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
            def monitor_messages():
                for line in lease.stdout:
                    if line.strip() == b"READY":
                        ready.set()
                    elif line.strip() == b"MANAGED":
                        managed.set()
                    elif line.strip() == b"RESTORED":
                        restored.set()

            threading.Thread(target=monitor_messages, daemon=True).start()
            try:
                probe = args.copy()
                probe[probe.index("-a") + 1] = f"duration:{READINESS_SECONDS}"
                probe[probe.index("-c") + 1] = "1"
                probe[-1] = str(Path(probe_folder) / "probe.pcapng")
                for attempt in range(1 + MAX_RESTARTS):
                    wait_for_helper(lease, ready, cancel, self.stop, "READY", 30 if attempt else 60)
                    logger.info("Monitor verified on %s (%s, %d MHz), attempt %d",
                                adapter["id"], adapter["phy"], frequency, attempt + 1)
                    report("Checking monitor reception for the selected AP")
                    before = receive_count(adapter["id"])
                    packets = self._dumpcap(probe, lease, READINESS_SECONDS, cancel, report, phase="readiness")
                    after = receive_count(adapter["id"])
                    received = after - before if after is not None and before is not None else None
                    logger.info("USB monitor readiness: target beacons=%d interface RX delta=%s", packets, received)
                    if packets:
                        break
                    if attempt == MAX_RESTARTS:
                        raise ValueError("NO_EVIDENCE: no Beacon from the selected AP after monitor checks and two USB restarts")
                    logger.info("Requesting managed recovery %d in the current helper session", attempt + 1)
                    ready.clear()
                    managed.clear()
                    send_command(lease, b"R", cancel, self.stop)
                    report("USB restored for a fresh check of the selected AP")
                    wait_for_helper(lease, managed, cancel, self.stop, "MANAGED", 45)
                    self._verify_target(adapter, target, frequency, cancel)
                    send_command(lease, b"A", cancel, self.stop)
                packets = self._dumpcap(args, lease, duration, cancel, report, phase="capture", path=path)
                if not packets:
                    raise ValueError("NO_EVIDENCE: monitor readiness passed but no target Beacon was received during collection")
                report("Capture ended; restoring adapter before validating frame evidence")
            finally:
                # EOF releases the lease even when capture failed or the GUI cancels.
                lease.stdin.close()
                try:
                    lease.wait(timeout=100)
                except subprocess.TimeoutExpired:
                    raise RuntimeError("Monitor helper did not finish restoration; inspect adapter on Ubuntu")
                finally:
                    if lease.poll() is not None:
                        lease.stdout.close()
                if lease.returncode:
                    raise RuntimeError(f"Monitor helper exit {lease.returncode}: {read_stderr(errors)}")
                if (ready.is_set() or managed.is_set()) and not restored.wait(timeout=1):
                    raise RuntimeError("Adapter restoration was not acknowledged; inspect adapter state")
                if restored.is_set():
                    logger.info("Monitor helper confirmed restoration of %s", adapter["id"])

    def _dumpcap(self, args, lease, duration, cancel, report, *, phase, path=None):
        if cancel.is_set() or self.stop.is_set():
            raise InterruptedError(f"Capture stopped before dumpcap {phase}")
        with tempfile.TemporaryFile() as errors:
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=errors,
                                    env={**os.environ, "LC_ALL": "C"})
            start = time.monotonic()
            stopped = False
            try:
                while proc.poll() is None:
                    if cancel.is_set() or self.stop.is_set():
                        stopped = True
                        break
                    if lease.poll() is not None:
                        raise RuntimeError(f"Monitor lease ended during dumpcap {phase}")
                    elapsed = time.monotonic() - start
                    if elapsed > duration + 10:
                        raise TimeoutError(f"dumpcap {phase} exceeded time limit")
                    if path is not None:
                        report(f"CAPTURING: {elapsed:.0f}/{duration}s; file {path.stat().st_size} bytes")
                    time.sleep(.25)
            finally:
                stop_process(proc)
            if cancel.is_set() or (stopped and path is None):
                raise InterruptedError(f"Capture stopped during dumpcap {phase}")
            stderr = read_stderr(errors)
            logger.info("dumpcap %s: exit=%s link-layer=IEEE802_11_RADIO stderr=%s",
                        phase, proc.returncode, stderr)
            if proc.returncode:
                raise RuntimeError(f"dumpcap {phase} failed (exit {proc.returncode}): {stderr}")
            match = re.search(r"Packets captured: ([0-9]+)", stderr)
            if not match:
                raise RuntimeError(f"dumpcap {phase} did not report a packet count: {stderr}")
            return int(match[1])


def receive_count(interface):
    try:
        return int((Path("/sys/class/net") / interface / "statistics/rx_packets").read_text())
    except (OSError, ValueError):
        return None


def read_stderr(handle):
    handle.seek(0, os.SEEK_END)
    handle.seek(max(0, handle.tell() - 8000))
    return handle.read().decode("utf-8", "replace").strip()


def wait_for_helper(lease, event, cancel, stop, state, timeout):
    deadline = time.monotonic() + timeout
    while not event.is_set() and lease.poll() is None and time.monotonic() < deadline:
        if cancel.is_set() or stop.is_set():
            raise InterruptedError(f"Capture cancelled while waiting for monitor helper {state}")
        time.sleep(.1)
    if not event.is_set():
        raise RuntimeError(f"Monitor helper did not reach {state}")


def send_command(lease, command, cancel, stop):
    if cancel.is_set() or stop.is_set():
        raise InterruptedError("Capture stopped before monitor recovery")
    try:
        lease.stdin.write(command)
        lease.stdin.flush()
    except BrokenPipeError:
        raise RuntimeError("Monitor helper exited before it could recover the USB adapter") from None
