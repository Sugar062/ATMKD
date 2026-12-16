"""Shared ownership of a selected USB interface across an Assessment."""
from contextlib import contextmanager
from contextvars import ContextVar
import os
from pathlib import Path
import re
import stat

# A workflow may call the standalone collector or Connected worker while owning
# the same interface. Other threads and application instances need a new lease.
_active = ContextVar("swa_usb_sessions", default=frozenset())


class ReceptionUnavailable(ValueError):
    """Measured readiness failure, without inferring a kernel/firmware cause."""

    def __init__(self, rx_deltas, *, targeted=True):
        deltas = list(rx_deltas)
        if any(value is not None and value > 0 for value in deltas):
            outcome = "target_not_observed" if targeted else "beacon_not_observed"
            detail = "USB received frames, but the target Beacon was not observed; check target/channel." if targeted else "USB RX advanced, but no Beacon metadata was verified on the test channel."
        elif deltas and all(value == 0 for value in deltas):
            outcome = "rx_silent"
            detail = "USB RX counter did not advance; driver/firmware/RF cause is unconfirmed."
        else:
            outcome = "rx_counter_unavailable"
            detail = "USB RX counters were unavailable or reset; radio-wide silence cannot be established."
        self.usb_reception = {"outcome": outcome, "rx_deltas": deltas}
        counter = ", ".join("unavailable" if value is None else str(value) for value in deltas)
        subject="target Beacon" if targeted else "Beacon metadata"
        super().__init__(f"NO_EVIDENCE: no usable {subject} across {len(deltas)} monitor checks "
                         f"(USB RX deltas: {counter}). Main capture did not start. {detail}")


def lease_directory(uid):
    runtime = Path("/run/user") / str(uid)
    return (runtime if runtime.is_dir() else Path("/tmp")) / f"secure-wave-usb-{uid}"


@contextmanager
def exclusive_usb(interface):
    import fcntl

    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface) or interface in {".", ".."}:
        raise ValueError("Invalid USB interface")
    if interface in _active.get():
        yield
        return

    uid = os.getuid()
    directory = lease_directory(uid)
    directory.mkdir(mode=0o700, exist_ok=True)
    descriptor = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("USB lease directory is not private to this account")
        lock = os.open(interface + ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=descriptor)
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("The selected USB adapter is in use by another Assessment") from None
            token = _active.set(_active.get() | {interface})
            try:
                yield
            finally:
                _active.reset(token)
        finally:
            os.close(lock)
    finally:
        os.close(descriptor)
