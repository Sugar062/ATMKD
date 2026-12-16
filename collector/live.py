"""Bounded passive capture with a privileged monitor lease and shared reader."""
from __future__ import annotations

import io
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
from collector.passive_capture import StreamResult, reduce_stream
from collector.usb_session import ReceptionUnavailable, exclusive_usb

logger = logging.getLogger(__name__)
READINESS_SECONDS = 5
MAX_RESTARTS = 2
HELPER = Path("/usr/local/lib/secure-wave/linux_monitor_helper.py")


def capture_args(interface, bssid, duration, path, *, advanced=False):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", bssid):
        raise ValueError("Invalid target BSSID")
    if not isinstance(duration, int) or not 1 <= duration <= 300:
        raise ValueError("Capture duration must be 1–300 seconds")
    target = bssid.lower()
    capture_filter = f"type mgt subtype beacon and wlan addr3 {target}"
    if advanced:
        subtypes = ("beacon", "probe-resp", "auth", "assoc-req", "assoc-resp",
                    "reassoc-req", "reassoc-resp", "deauth", "disassoc")
        allowed = " or ".join(f"type mgt subtype {name}" for name in subtypes)
        # Some libpcap versions have no symbolic Action subtype. Only accept
        # plaintext SA Query request/response fixed positions from type 0.
        allowed += " or (wlan[0] & 0xf0 = 0xd0 and wlan[24] = 8 and wlan[25] <= 1)"
        capture_filter = (f"type mgt and wlan[1] & 0xc7 = 0 and ({allowed}) and wlan addr3 {target}"
                          f" and (wlan addr1 {target} or wlan addr2 {target})")
    return [tool("dumpcap"), "-i", interface, "-p", "-y", "IEEE802_11_RADIO",
            "-f", capture_filter,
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
        self.restoration_confirmed = False

    def run(self, adapter, target, duration, path, cancel, report=lambda text: None):
        with exclusive_usb(adapter["id"]):
            return self._run(adapter, target, duration, path, cancel, report)

    def _run(self, adapter, target, duration, path, cancel, report):
        if self.active:
            raise RuntimeError("Capture already in progress")
        self.restoration_confirmed = False
        args = capture_args(adapter["id"], target.bssid, duration, path, advanced=True)
        if target.interface_id != adapter["id"] or adapter["bus"] != "USB":
            raise ValueError("Select a target scanned on this USB adapter")
        frequency = normalize_frequency_mhz(target.metadata.get("frequency_mhz"))
        if not HELPER.is_file() or HELPER.stat().st_uid != 0 or HELPER.stat().st_mode & 0o022:
            raise PermissionError("Install the root-owned monitor helper with scripts/setup_ubuntu.sh")
        path = Path(path)
        if path.exists() or path.is_symlink():
            raise FileExistsError(f"Capture already exists: {path}")
        if cancel.is_set():
            raise InterruptedError("Capture cancelled before checking the selected AP")
        self.active = True
        self.stop.clear()
        try:
            report("Checking selected network...")
            verified_frequency=self._verify_target(adapter, target, frequency, cancel)
            if isinstance(verified_frequency,int): frequency=verified_frequency
            self._capture_session(adapter, target, frequency, duration, args, path, cancel, report)
            return path
        finally:
            self.active = False

    def verify_reception(self, adapter, target, cancel, report, *, allow_reinitialize=False, reason="adapter_health"):
        if not HELPER.is_file() or HELPER.stat().st_uid != 0 or HELPER.stat().st_mode & 0o022:
            raise PermissionError("Install the root-owned monitor helper before recovery")
        with exclusive_usb(adapter["id"]):
            if self.active: raise RuntimeError("Adapter Busy")
            self.active=True
            self.restoration_confirmed=False
            self.stop.clear()
            try:
                frequency=normalize_frequency_mhz(target.metadata["frequency_mhz"])
                self._verify_rx_context(adapter,target,frequency,cancel)
                result=self._capture_session(adapter,target,frequency,5,None,None,cancel,report,manual=True,verify_only=True,allow_reinitialize=allow_reinitialize,reason=reason)
                if not self.restoration_confirmed: raise RuntimeError("Adapter restoration not confirmed")
                if cancel.is_set(): raise InterruptedError("Adapter recovery cancelled; cleanup completed")
                result['cleanup_confirmed']=True
                return result
            finally:
                self.active=False

    def _verify_rx_context(self, adapter, target, frequency, cancel):
        if target.bssid is not None:
            actual=self._verify_target(adapter,target,frequency,cancel,use_recent=False)
            if isinstance(actual,int) and actual!=frequency:
                raise ValueError('Target channel changed during collection; new metadata retained for bounded retry')
            return actual
        from .recovery import validate_adapter
        current=validate_adapter(adapter,cancel)
        if frequency not in {c['frequency_mhz'] for c in current.get('channels',[])}:
            raise ValueError('Recovery test channel is no longer enabled')

    def _metadata_probe(self, adapter, frequency, cancel, bssid=None):
        from .reader import execute
        args=[tool('tshark'),'-n','-l','-i',adapter['id'],'-a','duration:5','-c','20000' if bssid else '128',
              '-f','type mgt subtype beacon','-T','fields','-e','wlan.bssid','-e','radiotap.channel.freq']
        try:
            rows=execute(args,cancel,timeout=15).splitlines()
        except InterruptedError:
            raise
        except (OSError,RuntimeError) as exc:
            error=RuntimeError('Beacon metadata capture process failed')
            error.recovery_outcome='capture_process_error'
            raise error from None
        return sum(len(parts)==2 and re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',parts[0]) is not None
                   and parts[1]==str(frequency) and (bssid is None or parts[0].lower()==bssid.lower())
                   for parts in (row.split('\t') for row in rows))

    def _verify_target(self, adapter, target, frequency, cancel, *, use_recent=True):
        from .recovery import RecoveryJournal
        journal=RecoveryJournal(adapter,'target_verification')
        target.bssid=target.bssid.lower()
        from .linux import recent_target
        latest=recent_target(adapter,target.bssid) if use_recent else None
        if latest is not None:
            from .recovery import validate_adapter
            current=validate_adapter(adapter,cancel)
            enabled={c['frequency_mhz']:c for c in current['channels']}
            actual=normalize_frequency_mhz(latest['frequency_mhz'])
            if actual not in enabled: raise ValueError('Latest target frequency is not enabled')
            target.metadata.update(frequency_mhz=actual,channel=enabled[actual].get('channel',latest.get('channel')))
            journal.record('latest_target_hint',success=None,frequency=actual)
            return actual
        # Two bounded Managed observations. A missing row is not proof of AP absence.
        for check in range(2):
            if cancel.is_set(): raise InterruptedError('Target verification cancelled')
            result=scan(adapter['id'],cancel)
            current=next((item for item in result.interfaces if item['id']==adapter['id']),None)
            if current is None: raise ValueError('Selected USB adapter disappeared during target verification')
            if any(current.get(k)!=adapter.get(k) for k in ('device_path','phy','mac')):
                raise ValueError('Adapter removed or changed; refresh adapter selection')
            if current['bus']!='USB' or not current['monitor_supported']:
                raise ValueError('Select a USB adapter with monitor capability')
            enabled={c['frequency_mhz']:c for c in current['channels']}
            ap=next((ap for ap in result.access_points if ap.bssid.lower()==target.bssid),None)
            journal.record('managed_target_check',attempt=check+1,found=ap is not None)
            if ap is not None:
                actual=normalize_frequency_mhz(ap.metadata['frequency_mhz'])
                if actual not in enabled: raise ValueError('Observed target frequency is not enabled')
                target.metadata.update(frequency_mhz=actual,channel=enabled[actual].get('channel',ap.metadata.get('channel',target.metadata.get('channel'))))
                return actual
        if frequency not in enabled: raise ValueError('Last known target frequency is not enabled')
        journal.record('beacon_fallback',frequency=frequency,success=None)
        return frequency

    def _capture_session(self, adapter, target, frequency, duration, args, path, cancel, report, *, manual=False, verify_only=False, allow_reinitialize=True, reason=None):
        from .recovery import RecoveryJournal, adapter_state
        journal=RecoveryJournal(adapter, reason or ("manual_recovery" if manual else "automatic_rx_readiness"))
        journal.record("started", state=adapter_state(adapter["id"]), frequency=frequency,
                       target_bssid=target.bssid, session_id=f"{os.getpid()}-{time.monotonic_ns()}")
        # Hardware-validated scope: reuse the existing VIF recreation only after
        # a soft restart still has measured RX silence. Other adapters keep L1.
        automatic_reinitialize = (adapter.get("usb_id"), adapter.get("driver")) == ("2357:010c", "rtl8xxxu")
        reinitialized = False
        with tempfile.TemporaryFile() as errors:
            ready, managed, restored = threading.Event(), threading.Event(), threading.Event()
            report("Authorizing monitor mode on the selected USB adapter")
            lease = subprocess.Popen([tool("pkexec"), "/usr/bin/python3", "-I", str(HELPER), "--recover-v1" if manual else "--session-v2",
                                      adapter["id"], str(frequency), str(duration)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
            def monitor_messages():
                for line in lease.stdout:
                    if line.strip() == b"READY":
                        ready.set()
                    elif line.strip() == b"MANAGED":
                        managed.set()
                    elif line.startswith(b"STATE "):
                        import json
                        journal.record("device_state", **json.loads(line[6:]))
                    elif line.strip() == b"RESTORED":
                        restored.set()

            messages = threading.Thread(target=monitor_messages, daemon=True)
            messages.start()
            try:
                rx_deltas = []
                for attempt in range(1 + MAX_RESTARTS):
                    wait_for_helper(lease, ready, cancel, self.stop, "READY", 30 if attempt else 60)
                    logger.info("Monitor verified on %s (%s, %d MHz), attempt %d",
                                adapter["id"], adapter["phy"], frequency, attempt + 1)
                    report("Verifying target beacon...")
                    before = receive_count(adapter["id"])
                    # Measure radio reception independently of the target-specific
                    # capture socket; only Beacon BSSID/frequency metadata leaves tshark.
                    packets = self._metadata_probe(adapter, frequency, cancel, target.bssid)
                    after = receive_count(adapter["id"])
                    received = after - before if after is not None and before is not None else None
                    received = received if received is None or received >= 0 else None
                    rx_deltas.append(received)
                    journal.record("rx_check", level=2 if reinitialized else 1, attempt=attempt+1, frequency=frequency, rx_delta=received, beacons=packets, success=bool(packets))
                    logger.info("USB monitor readiness: target beacons=%d interface RX delta=%s", packets, received)
                    if packets:
                        report("Recovery successful. Starting capture..." if not verify_only else "Monitor RX verified during this check; restoring Managed state")
                        break
                    if received is not None and received > 0:
                        raise ReceptionUnavailable(rx_deltas, targeted=target.bssid is not None)
                    if attempt == MAX_RESTARTS:
                        raise ReceptionUnavailable(rx_deltas, targeted=target.bssid is not None)
                    logger.info("Requesting managed recovery %d in the current helper session", attempt + 1)
                    ready.clear()
                    managed.clear()
                    report("Automatically recovering adapter...")
                    if manual and allow_reinitialize and attempt == 1 and received != 0:
                        raise ReceptionUnavailable(rx_deltas, targeted=target.bssid is not None)
                    reinitialized = (allow_reinitialize and attempt == 1 and received == 0
                                     and (manual or automatic_reinitialize))
                    send_command(lease, b"I" if reinitialized else b"R", cancel, self.stop)
                    report("USB restored for a fresh check of the selected AP")
                    wait_for_helper(lease, managed, cancel, self.stop, "MANAGED", 45)
                    self._verify_rx_context(adapter, target, frequency, cancel)
                    send_command(lease, b"A", cancel, self.stop)
                if verify_only:
                    return dict(success=True, level=2 if reinitialized else 1, attempt=attempt+1, rx_delta=received, beacons=packets)
                from .recovery import note_rx_state
                note_rx_state(adapter["id"],False)
                journal.record("main_capture_start", frequency=frequency, target_bssid=target.bssid, same_monitor_session=True)
                packets = self._dumpcap(args, lease, duration, cancel, report, phase="capture", path=path, bssid=target.bssid)
                if not packets:
                    raise ValueError("NO_EVIDENCE: monitor readiness passed but no usable target Beacon or Probe Response survived capture reduction")
                report("Capture ended; restoring adapter before validating frame evidence")
            except Exception as exc:
                from .recovery import failure_outcome
                from .recovery import note_rx_state
                if failure_outcome(exc) in ("rx_silent","rx_counter_unavailable"):
                    note_rx_state(adapter["id"],True)
                elif failure_outcome(exc) in ("beacon_not_observed","target_not_observed"):
                    note_rx_state(adapter["id"],False)
                journal.record("failed", success=False, outcome=failure_outcome(exc), error_type=type(exc).__name__)
                raise
            finally:
                # EOF releases the lease even when capture failed or the GUI cancels.
                lease.stdin.close()
                try:
                    lease.wait(timeout=100 if ready.is_set() or managed.is_set() else 3)
                except subprocess.TimeoutExpired:
                    lease.terminate()
                    try: lease.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        lease.kill()
                        lease.wait(timeout=5)
                    raise RuntimeError("Monitor helper did not finish restoration; inspect adapter on Ubuntu")
                messages.join(timeout=1)
                lease.stdout.close()
                if restored.is_set():
                    self.restoration_confirmed = True
                    logger.info("Monitor helper confirmed restoration of %s", adapter["id"])
                journal.record("cleanup", success=self.restoration_confirmed and not lease.returncode, state=adapter_state(adapter["id"]))
                if lease.returncode in (126,127) and not ready.is_set() and not managed.is_set():
                    journal.record('authorization_cancelled',success=False,cleanup='not_started')
                    raise InterruptedError('Authorization cancelled or denied; adapter operation did not start')
                if cancel.is_set() and restored.is_set():
                    raise InterruptedError('Assessment cancelled; adapter restored')
                if lease.returncode:
                    raise RuntimeError(f"Monitor helper exit {lease.returncode}: {read_stderr(errors)}")
                if (ready.is_set() or managed.is_set()) and not self.restoration_confirmed:
                    raise RuntimeError("Adapter restoration was not acknowledged; inspect adapter state")

    def _dumpcap(self, args, lease, duration, cancel, report, *, phase, bssid, path=None):
        if cancel.is_set() or self.stop.is_set():
            raise InterruptedError(f"Capture stopped before dumpcap {phase}")
        with tempfile.TemporaryFile() as errors:
            # Capture unredacted frames only into a pipe. The reducer writes a new PCAPNG.
            proc = subprocess.Popen([*args[:-2], "-P", "-w", "-"], stdout=subprocess.PIPE, stderr=errors,
                                    env={**os.environ, "LC_ALL": "C"})
            result = StreamResult()

            def project():
                try:
                    with proc.stdout, (io.BytesIO() if path is None else os.fdopen(
                        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
                    )) as handle:
                        reduce_stream(proc.stdout, handle, bssid, result)
                except (OSError, ValueError) as exc:
                    result.error = exc

            worker = threading.Thread(target=project, name="capture-projection", daemon=True)
            try:
                worker.start()
            except RuntimeError:
                stop_process(proc)
                proc.stdout.close()
                raise
            start = time.monotonic()
            stopped = False
            try:
                while proc.poll() is None:
                    if result.error:
                        break
                    if cancel.is_set() or self.stop.is_set():
                        stopped = True
                        break
                    if lease.poll() is not None:
                        raise RuntimeError(f"Monitor lease ended during dumpcap {phase}")
                    if phase == "readiness" and result.advertisements:
                        break
                    elapsed = time.monotonic() - start
                    if elapsed > duration + 10:
                        raise TimeoutError(f"dumpcap {phase} exceeded time limit")
                    if path is not None:
                        report(f"CAPTURING: {elapsed:.0f}/{duration}s; file {result.bytes_written} bytes")
                    time.sleep(.25)
            finally:
                stop_process(proc)
                worker.join(timeout=5)
                if worker.is_alive():
                    raise RuntimeError("Capture reduction did not finish")
            stderr = read_stderr(errors)
            match = re.search(r"Packets captured: ([0-9]+)", stderr)
            accepted = int(match[1]) if match else None
            cancelled = cancel.is_set() or (stopped and path is None)
            logger.info("dumpcap %s: exit=%s cancelled=%s matched=%s retained=%d advertisements=%d bytes=%d",
                        phase, proc.returncode, cancelled, accepted, result.retained, result.advertisements,
                        result.bytes_written)
            if cancelled:
                raise InterruptedError(f"Capture cancelled during dumpcap {phase}")
            if proc.returncode:
                reduction = f"; reduction also reported: {result.error}" if result.error else ""
                raise RuntimeError(f"dumpcap {phase} failed (exit {proc.returncode}): {stderr}{reduction}")
            if result.error:
                raise RuntimeError(f"Capture reduction failed during {phase}: {result.error}") from result.error
            if accepted is None:
                raise RuntimeError(f"dumpcap {phase} did not report a packet count: {stderr}")
            if phase == "capture" and not result.advertisements:
                if not accepted:
                    raise ValueError("NO_EVIDENCE: dumpcap matched no target frames during main capture after Beacon readiness")
                raise ValueError(f"NO_EVIDENCE: dumpcap matched {accepted} frames, but reduction retained "
                                 f"{result.retained} frames and no usable Beacon or Probe Response")
            return result.advertisements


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
