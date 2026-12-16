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


def supports_interface_recreation(device):
    device = Path(device)
    driver = device / "driver"
    if not driver.is_symlink() or driver.resolve().name != "rtl8xxxu":
        return False
    for parent in device.parents:
        vendor, product = parent / "idVendor", parent / "idProduct"
        if vendor.is_file() and product.is_file():
            return (vendor.read_text().strip(), product.read_text().strip()) == ("2357", "010c")
    return False


def packet_capture_present(interface):
    index=(Path('/sys/class/net')/interface/'ifindex').read_text().strip()
    lines=Path('/proc/net/packet').read_text().splitlines()
    if lines:
        column=lines[0].split().index('Iface')
        if any(len(row.split())>column and row.split()[column]==index and
               (row.split()[2]=='3' or row.split()[3]=='0003') for row in lines[1:]):
            return True
    return False


def verify_idle(interface):
    """Root-side verification, scoped to this USB; never request secrets."""
    if packet_capture_present(interface):
        raise RuntimeError('USB has an active packet capture; recovery refused')
    from gi.repository import Gio, GLib
    bus=Gio.bus_get_sync(Gio.BusType.SYSTEM,None)
    nm='org.freedesktop.NetworkManager';root='/org/freedesktop/NetworkManager'
    def call(service,path,iface,method,sig=None,args=()):
        return bus.call_sync(service,path,iface,method,GLib.Variant(sig,args) if sig else None,
                             None,Gio.DBusCallFlags.NONE,2000,None).unpack()
    def props(service,path,iface):
        return call(service,path,'org.freedesktop.DBus.Properties','GetAll','(s)',(iface,))[0]
    device=call(nm,root,nm,'GetDeviceByIpIface','(s)',(interface,))[0]
    d=props(nm,device,nm+'.Device')
    if d['ActiveConnection']!='/' or d['State'] not in (10,30):
        raise RuntimeError('Selected USB is busy; disconnect its active connection before recovery')
    profiles=call(nm,root+'/Settings',nm+'.Settings','ListConnections')[0]
    if len(profiles)>128: raise RuntimeError('Too many profiles for bounded recovery preflight')
    verify_by=time.monotonic()+5
    for path in profiles:
        if time.monotonic()>verify_by: raise RuntimeError('Recovery profile verification timed out')
        c=call(nm,path,nm+'.Settings.Connection','GetSettings')[0].get('connection',{})
        if c.get('id')=='Secure Wave Connected Assessment' and c.get('interface-name')==interface:
            raise RuntimeError('Assessment profile cleanup is not complete; recovery refused')
    sup='fi.w1.wpa_supplicant1'
    state='interface_absent'
    try:
        path=call(sup,'/fi/w1/wpa_supplicant1',sup,'GetInterface','(s)',(interface,))[0]
    except GLib.Error as exc:
        if Gio.DBusError.get_remote_error(exc)!='fi.w1.wpa_supplicant1.InterfaceUnknown':
            raise RuntimeError('Cannot verify USB supplicant state') from None
    else:
        state=props(sup,path,sup+'.Interface')['State']
        if state not in ('disconnected','inactive','interface_disabled'):
            raise RuntimeError('USB supplicant is busy; recovery refused')
    print('STATE '+json.dumps(dict(nm_state=d['State'],supplicant=state,temporary_profiles=0)),flush=True)


def reinitialize_interface(interface, original):
    """Recreate only the selected VIF, on its existing single-interface USB PHY."""
    if snapshot(interface)!=original:
        raise RuntimeError('USB state changed before interface reinitialization')
    phy=Path('/sys/class/ieee80211')/original['phy']
    def same_radio():
        if str((phy/'device').resolve(strict=True))!=original['device']:
            raise RuntimeError('USB PHY identity changed; refusing interface recreation')
    def create():
        same_radio()
        if (Path('/sys/class/net')/interface).exists():
            raise RuntimeError('Interface name already in use')
        # Never add a VIF to a different/shared radio, even after a failed add.
        radio=next((r for r in re.split(r'(?m)^phy#',run('iw','dev'))
                    if r.startswith(original['phy'][3:]+'\n')), '')
        if re.search(r'^\s*Interface ',radio,re.M):
            raise RuntimeError('USB PHY acquired another interface; recreation refused')
        run('iw','phy',original['phy'],'interface','add',interface,'type','managed','addr',original['mac'])
    same_radio()
    run('nmcli','device','set',interface,'managed','no')
    run('ip','link','set','dev',interface,'down')
    run('iw','dev',interface,'del')
    try:
        create()
    finally:
        # One rollback creation if add failed; no reset/reload and no RX retries.
        if not (Path('/sys/class/net')/interface).exists():
            create()
        restore(interface,original)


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


def lease(interface, frequency, duration, *, recovery=False):
    if not 1 <= duration <= 300 or not 2300 <= frequency <= 7125:
        raise ValueError("Capture duration/frequency outside allowed range")
    original = snapshot(interface)
    if recovery:
        verify_idle(interface)
    pattern = frequency_pattern(original["phy"], frequency)
    if select.select([sys.stdin], [], [], 0)[0]:
        return
    deadline = time.monotonic() + duration + 90
    needs_restore = False
    reinitialized = False
    try:
        for attempt in range(1 + MAX_RESTARTS):
            needs_restore = True
            run("nmcli", "device", "set", interface, "managed", "no")
            enter_monitor(interface, original, frequency, pattern)
            print("READY", flush=True)
            command = wait_command(interface, original, deadline)
            if not command:
                return
            if command not in (b"R", b"I") or attempt == MAX_RESTARTS:
                raise ValueError("Invalid or repeated monitor restart request")
            if command == b'I' and attempt != 1:
                raise ValueError('Interface recreation is allowed once after soft recovery only')
            if command == b'I' and not supports_interface_recreation(original["device"]):
                raise ValueError("Interface recreation requires the validated USB and driver")

            restore(interface, original)
            needs_restore = False
            if original["managed"] == "yes":
                wait_for_disconnected(interface, deadline)
            if recovery or command == b'I':
                verify_idle(interface)
                if command == b'I':
                    reinitialized=True
                    needs_restore=True
                    reinitialize_interface(interface,original)
                    needs_restore=False
                    if original['managed']=='yes':
                        wait_for_disconnected(interface,deadline)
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
        if recovery or reinitialized:
            if original['managed']=='yes':
                wait_for_disconnected(interface,time.monotonic()+5,cancellable=False)
            verify_idle(interface)
        print("RESTORED", flush=True)


def wait_for_disconnected(interface, deadline, *, cancellable=True):
    ready_by = min(deadline, time.monotonic() + 5)
    while time.monotonic() < ready_by:
        if run("nmcli", "-g", "GENERAL.STATE", "device", "show", interface).split()[:1] == ["30"]:
            return
        if cancellable and select.select([sys.stdin], [], [], .1)[0]:
            raise InterruptedError("Monitor recovery stopped while NetworkManager was starting")
        if not cancellable:
            time.sleep(.1)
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
    if os.geteuid() != 0 or len(sys.argv) != 5 or sys.argv[1] not in ("--session-v2", "--recover-v1"):
        raise PermissionError("Run installed helper through pkexec: --session-v2 interface frequency duration")
    interface, frequency, duration = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    # One lease prevents two windows/processes from racing on the same USB radio.
    with open("/run/secure-wave-monitor.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, interrupted)
        lease(interface, frequency, duration, recovery=sys.argv[1]=='--recover-v1')


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
