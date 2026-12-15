#!/usr/bin/python3
"""Root-owned, isolated monitor lease. EOF/timeout/signals restore the selected USB.

Installed by setup_ubuntu.sh. Never import project code or accept command/path arguments.
"""
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time

TOOLS = {name: next((str(Path(folder) / name) for folder in ("/usr/sbin", "/usr/bin", "/sbin", "/bin")
                     if (Path(folder) / name).is_file()), "/usr/sbin/" + name)
         for name in ("iw", "ip", "nmcli")}


def run(name, *args):
    result = subprocess.run([TOOLS[name], *args], capture_output=True, text=True,
                            timeout=10, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    if result.returncode:
        raise RuntimeError(f"{name}: {result.stderr.strip()[:2000]}")
    return result.stdout


def identity(interface):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface) or interface.startswith("-"):
        raise ValueError("Invalid interface")
    path = Path("/sys/class/net") / interface
    device = (path / "device").resolve(strict=True)
    if not (path / "phy80211").exists():
        raise ValueError("Not a wireless interface")
    if not any((p / "idVendor").is_file() for p in (device, *device.parents)):
        raise ValueError("Only explicitly selected USB Wi-Fi adapters may be changed")
    return str(device), (path / "address").read_text().strip(), (path / "phy80211").resolve().name


def snapshot(interface):
    device, mac, phy = identity(interface)
    info = run("iw", "dev", interface, "info")
    wiphy = re.search(r"^\s*wiphy (\d+)\s*$", info, re.M)
    if not wiphy or "phy" + wiphy[1] != phy:
        raise ValueError("Interface PHY does not match sysfs")
    mode = re.search(r"^\s*type (\S+)", info, re.M)
    if not mode or mode[1] != "managed":
        raise ValueError("Adapter must initially be in managed mode")
    radios = re.split(r"(?m)^phy#", run("iw", "dev"))
    radio = next((r for r in radios if r.startswith(phy[3:] + "\n")), "")
    siblings = re.findall(r"^\s*Interface (\S+)", radio, re.M)
    if siblings != [interface]:
        raise ValueError("USB PHY must have exactly one interface; refusing shared radio")
    if "Not connected." not in run("iw", "dev", interface, "link"):
        raise ValueError("Disconnect the selected USB adapter before capture; keep Internet on the internal card")
    routes = json.loads(run("ip", "-j", "route", "show", "table", "all"))
    routes += json.loads(run("ip", "-j", "-6", "route", "show", "table", "all"))
    if any(r.get("dev") == interface for r in routes):
        raise ValueError("Selected adapter has routes; refusing to disrupt a network connection")
    flags = json.loads(run("ip", "-j", "link", "show", "dev", interface))[0]["flags"]
    managed = run("nmcli", "-g", "GENERAL.NM-MANAGED", "device", "show", interface).strip()
    if managed not in ("yes", "no"):
        raise ValueError("Cannot determine NetworkManager ownership")
    return {"device": device, "mac": mac, "phy": phy, "mode": mode[1],
            "up": "UP" in flags, "managed": managed}


def restore(interface, original):
    if identity(interface) != (original["device"], original["mac"], original["phy"]):
        raise RuntimeError("Adapter removed/replaced; refusing to change another device. Reconnect original USB and restore managed mode manually.")
    errors = []
    for name, args in [
        ("ip", ("link", "set", "dev", interface, "down")),
        ("iw", ("dev", interface, "set", "type", original["mode"])),
        ("ip", ("link", "set", "dev", interface, "up" if original["up"] else "down")),
        ("nmcli", ("device", "set", interface, "managed", original["managed"])),
    ]:
        try:
            run(name, *args)
        except Exception as exc:
            errors.append(str(exc))
    if errors:
        raise RuntimeError("Restoration failed: " + "; ".join(errors))
    if not re.search(r"^\s*type managed\s*$", run("iw", "dev", interface, "info"), re.M):
        raise RuntimeError("Restoration could not be verified")
    flags = json.loads(run("ip", "-j", "link", "show", "dev", interface))[0]["flags"]
    managed = run("nmcli", "-g", "GENERAL.NM-MANAGED", "device", "show", interface).strip()
    if ("UP" in flags) != original["up"] or managed != original["managed"]:
        raise RuntimeError("Restored link state/NetworkManager ownership differs from original snapshot")


MAX_RESTARTS = 2


def frequency_pattern(phy, frequency):
    capabilities = run("iw", "phy", phy, "info")
    if not re.search(r"^\s*\* monitor\s*$", capabilities, re.M):
        raise ValueError("Driver does not advertise monitor mode")
    pattern = rf"{frequency}(?:\.0+)? MHz"
    channel = re.search(rf"^\s*\* {pattern} \[\d+\]([^\n]*)", capabilities, re.M)
    if not channel or "disabled" in channel[1].lower():
        raise ValueError("Frequency unsupported or disabled by regulatory rules")
    return pattern


def enter_monitor(interface, original, frequency, pattern):
    if identity(interface) != (original["device"], original["mac"], original["phy"]):
        raise RuntimeError("USB adapter identity changed")
    managed = run("nmcli", "-g", "GENERAL.NM-MANAGED", "device", "show", interface).strip()
    if managed != "no":
        raise RuntimeError("NetworkManager has not released the selected USB adapter")
    run("ip", "link", "set", "dev", interface, "down")
    # The USB remains unassociated in monitor mode. Request reception from
    # other BSSs explicitly; the unprivileged collector still filters the target.
    run("iw", "dev", interface, "set", "monitor", "otherbss")
    run("ip", "link", "set", "dev", interface, "up")
    run("iw", "dev", interface, "set", "freq", str(frequency))
    info = run("iw", "dev", interface, "info")
    flags = json.loads(run("ip", "-j", "link", "show", "dev", interface))[0]["flags"]
    if "UP" not in flags or not re.search(r"^\s*type monitor\s*$", info, re.M) or not re.search(
        rf"^\s*channel \d+ \({pattern}\)", info, re.M
    ):
        raise RuntimeError("Monitor link/mode/frequency verification failed")


def read_command():
    return os.read(sys.stdin.fileno(), 1)


def lease(interface, frequency, duration):
    if not 1 <= duration <= 300 or not 2300 <= frequency <= 7125:
        raise ValueError("Capture duration/frequency outside allowed range")
    original = snapshot(interface)
    pattern = frequency_pattern(original["phy"], frequency)
    if select.select([sys.stdin], [], [], 0)[0]:
        return
    deadline = time.monotonic() + duration + 90
    needs_restore = False
    try:
        for attempt in range(1 + MAX_RESTARTS):
            needs_restore = True
            run("nmcli", "device", "set", interface, "managed", "no")
            enter_monitor(interface, original, frequency, pattern)
            print("READY", flush=True)
            command = wait_command(interface, original, deadline)
            if not command:
                return
            if command != b"R" or attempt == MAX_RESTARTS:
                raise ValueError("Invalid or repeated monitor restart request")

            restore(interface, original)
            needs_restore = False
            if original["managed"] == "yes":
                wait_for_disconnected(interface, deadline)
            print("MANAGED", flush=True)
            command = wait_command(interface, original, deadline, scanning=True)
            if not command:
                return
            if command != b"A" or deadline - time.monotonic() < duration + 5:
                raise ValueError("Invalid or late monitor activation request")
            if snapshot(interface) != original:
                raise ValueError("USB adapter state changed after managed rescan")
            pattern = frequency_pattern(original["phy"], frequency)
    finally:
        if needs_restore:
            restore(interface, original)
        print("RESTORED", flush=True)


def wait_for_disconnected(interface, deadline):
    ready_by = min(deadline, time.monotonic() + 5)
    while time.monotonic() < ready_by:
        if run("nmcli", "-g", "GENERAL.STATE", "device", "show", interface).split()[:1] == ["30"]:
            return
        if select.select([sys.stdin], [], [], .1)[0]:
            raise InterruptedError("Monitor recovery stopped while NetworkManager was starting")
    raise RuntimeError("NetworkManager did not return USB to disconnected state")


def wait_command(interface, original, deadline, *, scanning=False):
    while (remaining := deadline - time.monotonic()) > 0:
        device, mac, phy = identity(interface)
        # NetworkManager may temporarily randomize MAC during a managed scan.
        if (device, phy) != (original["device"], original["phy"]) or (not scanning and mac != original["mac"]):
            raise RuntimeError("USB adapter identity changed")
        if select.select([sys.stdin], [], [], min(.25, remaining))[0]:
            return read_command()
    raise RuntimeError("Monitor lease expired")


def interrupted(signum, frame):
    raise InterruptedError("Monitor lease interrupted")


def main():
    import fcntl
    if os.geteuid() != 0 or len(sys.argv) != 5 or sys.argv[1] != "--session-v2":
        raise PermissionError("Run installed helper through pkexec: --session-v2 interface frequency duration")
    interface, frequency, duration = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    # One lease prevents two windows/processes from racing on the same USB radio.
    with open("/run/secure-wave-monitor.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, interrupted)
        lease(interface, frequency, duration)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
