"""Synthetic Linux outputs/processes: these tests never change a real adapter."""
import io
import json
from queue import Queue
from pathlib import Path
from types import SimpleNamespace
import threading
from unittest.mock import Mock

import jsonschema
import pytest

from application.wifi_evidence.service import WifiEvidenceService
from collector import linux, live
from collector.pipeline import anonymize, validate
from collector.reader import PcapReader
from processing.evidence_quality import evidence_quality
from scripts import linux_monitor_helper as helper
from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment, synthetic_row

IW = """phy#1
    Interface wlx123
        addr 02:11:22:33:44:66
        type managed
phy#0
    Interface wlan0
        addr 02:aa:bb:cc:dd:ee
        type managed
"""
PHY = """Wiphy phy1
    Supported interface modes:
         * managed
         * monitor
    Band 1:
        Frequencies:
            * 2412 MHz [1] (20.0 dBm)
            * 2437 MHz [6] (20.0 dBm)
            * 2484 MHz [14] (disabled)
"""
TPLINK_PHY = """Wiphy phy2
    Supported interface modes:
         * monitor
    Band 1:
        Frequencies:
            * 2412.0 MHz [1] (23.0 dBm)
            * 2417.0 MHz [2] (23.0 dBm)
            * 2422.0 MHz [3] (23.0 dBm)
            * 2427.0 MHz [4] (23.0 dBm)
            * 2432.0 MHz [5] (23.0 dBm)
            * 2437.0 MHz [6] (23.0 dBm)
            * 2442.0 MHz [7] (23.0 dBm)
            * 2447.0 MHz [8] (23.0 dBm)
            * 2452.0 MHz [9] (23.0 dBm)
            * 2457.0 MHz [10] (23.0 dBm)
            * 2462.0 MHz [11] (23.0 dBm)
            * 2467.0 MHz [12] (23.0 dBm)
            * 2472.0 MHz [13] (23.0 dBm)
            * 2484.0 MHz [14] (disabled)
"""
SCAN = r"Mạng\: Lab:02\:11\:22\:33\:44\:55:1:2412 MHz:78:WPA2 WPA3:(none):pair_ccmp key_mgmt_psk key_mgmt_sae"


def test_linux_adapter_and_channel_parsers():
    adapters = linux.interfaces(IW)
    assert [a["id"] for a in adapters] == ["wlx123", "wlan0"]
    assert adapters[0]["phy"] == "phy1"
    info = linux.phy_info(PHY)
    assert info["monitor_supported"]
    assert [c["channel"] for c in info["channels"]] == [1, 6]
    assert not linux.phy_info(PHY.replace("* monitor", "* AP"))["monitor_supported"]


def test_tplink_decimal_frequency_and_phy_mapping(monkeypatch):
    iw = "phy#2\n    Interface wlx021122334466\nphy#1\n    Interface wlp2s0"
    execute = Mock(side_effect=[iw, TPLINK_PHY, PHY])
    monkeypatch.setattr(linux, "tool", lambda name: name)
    monkeypatch.setattr(linux, "execute", execute)
    usb, internal = linux.discover_adapters()
    assert (usb["id"], usb["phy"]) == ("wlx021122334466", "phy2")
    assert (internal["id"], internal["phy"]) == ("wlp2s0", "phy1")
    assert [call.args[0] for call in execute.call_args_list] == [
        ["iw", "dev"], ["iw", "phy", "phy2", "info"], ["iw", "phy", "phy1", "info"],
    ]
    assert usb["monitor_supported"]
    assert [c["frequency_mhz"] for c in usb["channels"]] == list(range(2412, 2473, 5))
    assert all(type(c["frequency_mhz"]) is int for c in usb["channels"])
    restricted = TPLINK_PHY.replace("(23.0 dBm)", "(23.0 dBm) (no IR)")
    restricted += "    * 2484.5 MHz [14]\n"
    assert linux.phy_info(restricted)["channels"][-1] == {
        "frequency_mhz": 2472, "channel": 13, "restrictions": "(23.0 dBm) (no IR)",
    }
    scan = linux.parse_scan(SCAN.replace("2412 MHz", "2412.0 MHz"), usb["id"])
    assert scan.access_points[0].metadata["frequency_mhz"] == 2412


def test_sysfs_usb_detection(tmp_path):
    root = tmp_path / "net"
    device = root / "wlx123" / "device"
    device.mkdir(parents=True)
    for name, value in {"idVendor": "2357", "idProduct": "010c", "manufacturer": "TP-Link", "product": "TL-WN722N"}.items():
        (device / name).write_text(value)
    (root / "wlx123" / "operstate").write_text("down")
    adapter = linux.adapter_details({"id": "wlx123"}, root)
    assert adapter["bus"] == "USB" and adapter["usb_id"] == "2357:010c"
    assert adapter["description"] == "TL-WN722N"


def test_helper_identity_rejects_internal_and_invalid_names(monkeypatch, tmp_path):
    root = tmp_path / "net"
    device = root / "wlx123" / "device"
    device.mkdir(parents=True)
    (root / "wlx123" / "phy80211").mkdir()
    (root / "wlx123" / "address").write_text("02:11:22:33:44:66")
    monkeypatch.setattr(helper, "Path", lambda value: root if value == "/sys/class/net" else Path(value))
    for name in ("../wlan0", "--help", "wlan0;reboot", "x" * 16):
        with pytest.raises(ValueError, match="Invalid interface"):
            helper.identity(name)
    with pytest.raises(ValueError, match="USB"):
        helper.identity("wlx123")
    (device / "idVendor").write_text("2357")
    assert helper.identity("wlx123")[1] == "02:11:22:33:44:66"


def test_scan_unicode_hidden_duplicate_ssid_and_flags():
    result = linux.parse_scan(SCAN + "\n" + SCAN.replace("44\\:55", "44\\:56") + "\n" + SCAN.replace("Mạng\\: Lab", ""), "wlx123")
    assert len(result.access_points) == 2  # same BSSID merged, not same SSID
    assert any(ap.ssid == "Mạng: Lab" for ap in result.access_points)
    assert any(ap.ssid == "" for ap in result.access_points)
    assert "key_mgmt_sae" in result.access_points[0].metadata["authentication_summary"]
    assert result.access_points[0].security["protocol"] == "WPA2 WPA3"
    assert "risk" not in json.dumps(result.access_points[0].security)


@pytest.mark.parametrize("text", ["broken:row", SCAN.replace("02\\:11", "invalid"), SCAN.replace("2412 MHz", "bad")])
def test_malformed_scan_rejected(text):
    with pytest.raises(ValueError):
        linux.parse_scan(text, "wlx123")


def test_scan_requires_explicit_interface_and_routes_linux(monkeypatch):
    monkeypatch.setattr(linux, "discover_adapters", lambda cancel=None: [{"id": "wlx123"}])
    with pytest.raises(ValueError, match="explicitly"):
        linux.scan(None)
    monkeypatch.setattr(linux, "tool", lambda name: name)
    command = Mock(return_value=SCAN)
    monkeypatch.setattr(linux, "execute", command)
    monkeypatch.setattr("secure_wave.collectors.scanner.platform.system", lambda: "Linux")
    from secure_wave.collectors.scanner import scan_networks
    result = scan_networks("wlx123")
    assert result.source_tool == "nmcli" and result.interfaces[0]["id"] == "wlx123"
    assert command.call_args.args[0][-3:] == ["wlx123", "--rescan", "yes"]
    monkeypatch.setattr(linux, "execute", Mock(side_effect=InterruptedError("cancelled")))
    with pytest.raises(InterruptedError):
        linux.scan("wlx123")


def test_live_args_are_beacon_only_and_bounded(monkeypatch, tmp_path):
    monkeypatch.setattr(live, "tool", lambda name: name)
    args = live.capture_args("wlx123", BSSID, 30, tmp_path / "capture.pcapng")
    assert args[args.index("-f") + 1] == f"type mgt subtype beacon and wlan addr3 {BSSID}"
    assert "IEEE802_11_RADIO" in args and "filesize:16384" in args and "duration:30" in args
    for bssid, duration in [("bad;command", 30), (BSSID, 0), (BSSID, 301)]:
        with pytest.raises(ValueError):
            live.capture_args("wlx123", bssid, duration, tmp_path / "x")


@pytest.fixture
def helper_commands(monkeypatch):
    calls = []
    monkeypatch.setattr(helper, "read_command", lambda: b"")
    monkeypatch.setattr(helper, "identity", lambda interface: ("/usb/1", "02:11:22:33:44:66", "phy1"))
    def command(name, *args):
        calls.append((name, args))
        if name == "iw" and args == ("dev",): return IW
        if name == "iw" and args[-1] == "link": return "Not connected."
        if name == "iw" and args[-1] == "info":
            if args[0] == "phy": return PHY
            mode_changes = [a[-2:] for tool, a in calls if tool == "iw" and "set" in a
                            and a[-2] in {"type", "monitor"}]
            if mode_changes and mode_changes[-1] == ("monitor", "otherbss"):
                return "type monitor\nwiphy 1\nchannel 1 (2412 MHz)\n"
            return "type managed\nwiphy 1\n"
        if name == "nmcli" and args[0] == "-g":
            if args[1] == "GENERAL.STATE":
                return "30 (disconnected)"
            return next((a[-1] for _, a in reversed(calls) if a[-2:-1] == ("managed",)), "yes")
        if name == "ip" and "route" in args: return "[]"
        if name == "ip" and args[0] == "-j": return '[{"flags": ["UP"]}]'
        return ""
    monkeypatch.setattr(helper, "run", command)
    monkeypatch.setattr(helper.select, "select", Mock(side_effect=[([], [], []), ([helper.sys.stdin], [], [])]))
    return calls, command


def test_monitor_lease_restores_selected_adapter(helper_commands, capsys):
    calls, _ = helper_commands
    helper.lease("wlx123", 2412, 30)
    assert capsys.readouterr().out == "READY\nRESTORED\n"
    assert ("iw", ("dev", "wlx123", "set", "monitor", "otherbss")) in calls
    assert ("iw", ("dev", "wlx123", "set", "type", "managed")) in calls
    assert ("nmcli", ("device", "set", "wlx123", "managed", "yes")) in calls
    assert not any("wlan0" in args for _, args in calls)


@pytest.mark.parametrize("frequency", [2412, 2484])
def test_helper_tplink_decimal_frequency(monkeypatch, helper_commands, frequency, capsys):
    calls, command = helper_commands

    def decimal(name, *args):
        if args == ("phy", "phy1", "info"):
            return TPLINK_PHY
        return command(name, *args).replace("(2412 MHz)", "(2412.0 MHz)")

    monkeypatch.setattr(helper, "run", decimal)
    if frequency == 2484:
        with pytest.raises(ValueError, match="disabled"):
            helper.lease("wlx123", frequency, 30)
        assert not any("set" in args for _, args in calls)
    else:
        helper.lease("wlx123", frequency, 30)
        assert capsys.readouterr().out == "READY\nRESTORED\n"
        assert ("iw", ("dev", "wlx123", "set", "freq", "2412")) in calls


def test_cancelled_request_does_not_enter_monitor(monkeypatch, helper_commands):
    calls, _ = helper_commands
    monkeypatch.setattr(helper.select, "select", lambda *args: ([helper.sys.stdin], [], []))
    helper.lease("wlx123", 2412, 30)
    assert not any("set" in args for _, args in calls)


@pytest.mark.parametrize("failure", ["ownership", "down", "mode", "up", "frequency", "verify", "unplug"])
def test_monitor_setup_failures_attempt_restore(monkeypatch, helper_commands, failure):
    calls, command = helper_commands
    def fail(name, *args):
        should_fail = ((failure == "ownership" and args[-2:] == ("managed", "no")) or
                       (failure == "down" and args == ("link", "set", "dev", "wlx123", "down")) or
                       (failure == "mode" and args[-2:] == ("monitor", "otherbss")) or
                       (failure == "up" and args == ("link", "set", "dev", "wlx123", "up")) or
                       (failure == "frequency" and "freq" in args))
        if should_fail:
            monkeypatch.setattr(helper, "run", command)
            raise PermissionError("mock failure")
        value = command(name, *args)
        if failure == "verify" and args == ("dev", "wlx123", "info") and any("monitor" in a for _, a in calls):
            return "type managed"
        return value
    monkeypatch.setattr(helper, "run", fail)
    if failure == "unplug":
        monkeypatch.setattr(helper.select, "select", lambda *args: ([], [], []))
        identities = iter([("/usb/1", "02:11:22:33:44:66", "phy1")] * 2 + [("/usb/other", "changed", "phy9"), ("/usb/1", "02:11:22:33:44:66", "phy1")])
        monkeypatch.setattr(helper, "identity", lambda interface: next(identities))
    with pytest.raises((RuntimeError, PermissionError)):
        helper.lease("wlx123", 2412, 30)
    assert ("iw", ("dev", "wlx123", "set", "type", "managed")) in calls


@pytest.mark.parametrize("case", ["connected", "routed", "shared", "mode", "phy", "monitor", "channel"])
def test_monitor_rejects_unsafe_context(monkeypatch, helper_commands, case):
    calls, command = helper_commands
    def unsafe(name, *args):
        value = command(name, *args)
        if case == "connected" and args[-1] == "link": return "Connected to 02:11:22:33:44:55"
        if case == "routed" and name == "ip" and "route" in args: return '[{"dev":"wlx123"}]'
        if case == "shared" and args == ("dev",): return IW.replace("phy#0", "    Interface p2p1\nphy#0")
        if case == "mode" and args == ("dev", "wlx123", "info"): return "type AP"
        if case == "phy" and args == ("dev", "wlx123", "info"): return "type managed\nwiphy 2\n"
        if case == "monitor" and args[0] == "phy": return PHY.replace("* monitor", "* AP")
        return value
    monkeypatch.setattr(helper, "run", unsafe)
    with pytest.raises(ValueError):
        helper.lease("wlx123", 5200 if case == "channel" else 2412, 30)
    assert not any("set" in args for _, args in calls)


def test_removed_adapter_never_restores_other_device(monkeypatch):
    monkeypatch.setattr(helper, "identity", lambda interface: ("replacement", "new", "phy2"))
    command = Mock()
    monkeypatch.setattr(helper, "run", command)
    with pytest.raises(RuntimeError, match="removed/replaced"):
        helper.restore("wlx123", {"device": "old", "mac": "old", "phy": "phy1"})
    command.assert_not_called()


def test_restore_continues_after_command_error(monkeypatch, helper_commands):
    calls, command = helper_commands
    def fail(name, *args):
        if args[-2:] == ("type", "managed"):
            raise PermissionError("driver failure")
        return command(name, *args)
    monkeypatch.setattr(helper, "run", fail)
    with pytest.raises(RuntimeError, match="Restoration failed"):
        helper.restore("wlx123", {"device": "/usb/1", "mac": "02:11:22:33:44:66", "phy": "phy1", "mode": "managed", "up": True, "managed": "yes"})
    assert ("nmcli", ("device", "set", "wlx123", "managed", "yes")) in calls


def test_restore_verifies_link_state(helper_commands):
    with pytest.raises(RuntimeError, match="differs from original"):
        helper.restore("wlx123", {"device": "/usb/1", "mac": "02:11:22:33:44:66", "phy": "phy1", "mode": "managed", "up": False, "managed": "no"})


@pytest.mark.parametrize("finish", ["normal", "stop", "cancel", "dumpcap_error", "lease_error", "restore_missing"])
def test_live_lifecycle_always_releases_helper(monkeypatch, tmp_path, finish):
    adapter = {"id": "wlx123", "phy": "phy1", "bus": "USB", "monitor_supported": True, "device_path": "/usb/1",
               "mac": "02:11:22:33:44:66", "channels": [{"frequency_mhz": 2412}]}
    target = SimpleNamespace(bssid=BSSID, interface_id="wlx123", metadata={"frequency_mhz": "2412.0"})
    monkeypatch.setattr(live, "scan", lambda *args: SimpleNamespace(interfaces=[adapter], access_points=[target]))
    target.metadata["frequency_mhz"] = 2412
    monkeypatch.setattr(live, "receive_count", lambda interface: 0)
    monkeypatch.setattr(live, "read_stderr", lambda handle: "Packets captured: 1")
    monkeypatch.setattr(live, "HELPER", SimpleNamespace(is_file=lambda: True, stat=lambda: SimpleNamespace(st_uid=0, st_mode=0o644)))
    monkeypatch.setattr(live, "tool", lambda name: name)
    monkeypatch.setattr(live.time, "sleep", lambda seconds: None)
    response = b"READY\n" if finish == "restore_missing" else b"READY\nRESTORED\n"
    lease = Mock(stdin=io.BytesIO(), stdout=io.BytesIO(response), returncode=0)
    lease.poll.return_value = None
    lease.wait.return_value = 0
    from tests.wifi_evidence.passive_packets import beacon, classic
    proc = Mock(stdout=io.BytesIO(classic(beacon())), returncode=0)
    proc.poll.side_effect = [None, 0, 0]
    if finish == "dumpcap_error": proc.returncode = 1
    if finish == "lease_error": lease.returncode = 1
    readiness=Mock(return_value=1)
    monkeypatch.setattr(live.LiveCapture,"_metadata_probe",readiness)
    monkeypatch.setattr(live.subprocess, "Popen", Mock(side_effect=[lease, proc]))
    instance, cancel = live.LiveCapture(), threading.Event()
    def report(text):
        if text.startswith("CAPTURING:"):
            if finish == "stop": instance.stop.set()
            if finish == "cancel": cancel.set()
    path = tmp_path / "capture.pcapng"
    if finish in ("cancel", "dumpcap_error", "lease_error", "restore_missing"):
        with pytest.raises((RuntimeError, InterruptedError)):
            instance.run(adapter, target, 30, path, cancel, report)
    else:
        assert instance.run(adapter, target, 30, path, cancel, report) == path
    assert lease.stdin.closed and lease.wait.called and not instance.active
    assert instance.restoration_confirmed is (finish != "restore_missing")
    assert live.subprocess.Popen.call_args_list[0].args[0][-3:] == ["wlx123", "2412", "30"]
    final_args = live.subprocess.Popen.call_args_list[1].args[0]
    assert readiness.call_args.args[1]==2412 and readiness.call_args.args[3]==BSSID
    assert "type mgt subtype auth" in final_args[final_args.index("-f") + 1]
    assert final_args[-3:] == ["-P", "-w", "-"]
    assert "duration:30" in final_args
    assert not list(tmp_path.glob("*/probe.pcapng"))


@pytest.mark.parametrize("case", ["empty_stdout", "no_frames", "reduction", "dumpcap_error", "first_beacon_discarded"])
def test_dumpcap_distinguishes_pipeline_stages(monkeypatch, tmp_path, case):
    from tests.wifi_evidence.passive_packets import AP, BROADCAST, FIXED_AD, beacon, classic, frame

    stream, count, status = b"", 0, 0
    expected = RuntimeError, "Capture reduction failed.*no PCAP header"
    if case == "no_frames":
        stream = classic()
        expected = ValueError, "dumpcap matched no target frames"
    elif case == "reduction":
        stream, count = classic(frame(12, b"\x02\x00")), 1
        expected = ValueError, "reduction retained 1 frames and no usable Beacon"
    elif case == "dumpcap_error":
        status = 2
        expected = RuntimeError, "dumpcap capture failed \\(exit 2\\).*permission denied"
    elif case == "first_beacon_discarded":
        invalid = frame(8, FIXED_AD, sender=AP, receiver=BROADCAST, flags=0x40)
        stream, count = classic(invalid, beacon()), 2

    process = Mock(stdout=io.BytesIO(stream), returncode=status)
    process.poll.return_value = status
    monkeypatch.setattr(live.subprocess, "Popen", Mock(return_value=process))
    monkeypatch.setattr(live, "read_stderr", lambda handle: "permission denied" if status else f"Packets captured: {count}")
    instance = live.LiveCapture()
    path = tmp_path / "capture.pcapng"
    args = ["dumpcap", "-w", str(path)]
    if case == "first_beacon_discarded":
        assert instance._dumpcap(args, Mock(), 5, threading.Event(), Mock(), phase="readiness", bssid=BSSID) == 1
        assert not path.exists()
    else:
        kind, message = expected
        with pytest.raises(kind, match=message):
            instance._dumpcap(args, Mock(), 5, threading.Event(), Mock(), phase="capture", bssid=BSSID, path=path)


def test_live_rejects_changed_phy_before_starting_helper(monkeypatch, tmp_path):
    adapter = {"id": "wlx123", "phy": "phy2", "device_path": "/usb/1"}
    target = SimpleNamespace(bssid=BSSID)
    monkeypatch.setattr(live, "tool", lambda name: name)
    adapter["bus"] = "USB"
    target.interface_id = "wlx123"
    target.metadata = {"frequency_mhz": 2412}
    monkeypatch.setattr(live, "scan", lambda *args: SimpleNamespace(interfaces=[dict(adapter, phy="phy3")]))
    popen = Mock()
    monkeypatch.setattr(live.subprocess, "Popen", popen)
    with pytest.raises(ValueError, match="Adapter removed or changed"):
        live.LiveCapture().run(adapter, target, 30, tmp_path / "capture.pcapng", threading.Event())
    popen.assert_not_called()


@pytest.mark.parametrize("beacon_counts, rx_step", [([0, 1, 12], 0), ([0, 0, 0], 1), ([0, 0, 0], 0)])
def test_live_restarts_over_same_helper_pipe(monkeypatch, tmp_path, beacon_counts, rx_step):
    adapter = {"id": "wlx123", "phy": "phy1", "bus": "USB"}
    target = SimpleNamespace(bssid=BSSID, interface_id="wlx123", metadata={"frequency_mhz": 2412})
    instance = live.LiveCapture()
    monkeypatch.setattr(instance, "_verify_target", Mock())
    monkeypatch.setattr(instance, "_metadata_probe", Mock(side_effect=beacon_counts[:-1] if beacon_counts[-1] else beacon_counts))
    monkeypatch.setattr(instance, "_dumpcap", Mock(return_value=beacon_counts[-1]))
    # An increasing RX counter does not establish reception of the target Beacon.
    monkeypatch.setattr(live, "receive_count", Mock(side_effect=(i * rx_step for i in range(6))))
    monkeypatch.setattr(live, "tool", lambda name: name)
    monkeypatch.setattr(live, "HELPER", SimpleNamespace(is_file=lambda: True, stat=lambda: SimpleNamespace(st_uid=0, st_mode=0o644)))
    messages = Queue()
    messages.put(b"READY\n")

    def close():
        messages.put(b"RESTORED\n")
        messages.put(None)

    stdin = Mock()
    stdin.write.side_effect = lambda data: messages.put(b"MANAGED\n" if data == b"R" else b"READY\n")
    stdin.close.side_effect = close
    stdout = Mock()
    stdout.__iter__ = lambda _: iter(messages.get, None)
    lease = Mock(stdin=stdin, stdout=stdout, returncode=0)
    lease.poll.return_value = None
    launch = Mock(return_value=lease)
    monkeypatch.setattr(live.subprocess, "Popen", launch)
    path = tmp_path / "capture.pcapng"
    if beacon_counts[-1]:
        assert instance.run(adapter, target, 30, path, threading.Event()) == path
        assert instance._dumpcap.call_args.kwargs["phase"] == "capture"
    else:
        with pytest.raises(ValueError, match=rf"NO_EVIDENCE.*USB RX deltas: {rx_step}"):
            instance.run(adapter, target, 30, path, threading.Event())
        assert instance._metadata_probe.call_count == (1 if rx_step else 3)
        instance._dumpcap.assert_not_called()
        assert not path.exists()
    launch.assert_called_once()
    recovery_count = 0 if rx_step else beacon_counts.count(0) - (not beacon_counts[-1])
    assert [call.args[0] for call in stdin.write.call_args_list] == [b"R", b"A"] * recovery_count
    assert instance._verify_target.call_count == recovery_count + 1
    stdin.close.assert_called_once()
    stdout.close.assert_called_once()
    assert instance.restoration_confirmed
    assert not instance.active


@pytest.mark.parametrize("commands,raises,ready", [
    ([b"R", b"A", b""], False, 2),
    ([b"R", b""], False, 1),
    ([b"R", b"A", b"R", b"A", b"R"], True, 3),
    ([b"?"], True, 1),
])
def test_helper_only_restarts_selected_radio_within_one_lease(
    monkeypatch, helper_commands, commands, raises, ready, capsys
):
    calls, _ = helper_commands
    monkeypatch.setattr(helper, "read_command", Mock(side_effect=commands))
    monkeypatch.setattr(helper.select, "select", Mock(
        side_effect=[([], [], [])] + [([helper.sys.stdin], [], [])] * len(commands)
    ))
    if raises:
        with pytest.raises(ValueError, match="restart request"):
            helper.lease("wlx123", 2412, 30)
    else:
        helper.lease("wlx123", 2412, 30)
    notices = capsys.readouterr().out.splitlines()
    assert notices.count("READY") == ready and notices[-1] == "RESTORED"
    assert notices.count("MANAGED") == commands.count(b"A") + (commands[-2:] == [b"R", b""])
    assert calls.count(("nmcli", ("device", "set", "wlx123", "managed", "no"))) == ready
    assert calls.count(("nmcli", ("device", "set", "wlx123", "managed", "yes"))) == ready
    assert calls.count(("iw", ("dev", "wlx123", "set", "freq", "2412"))) == ready


def test_evidence_quality_not_just_frame_count():
    row = synthetic_row()
    row["wlan.fixed.beacon"] = ["100"]
    full = synthetic_assessment([row]).build(BSSID)
    assert evidence_quality()["status"] == "NO_EVIDENCE"
    assert evidence_quality(full, 1)["status"] == "EVIDENCE_READY"
    assert evidence_quality(full, 6)["status"] == "PARTIAL_EVIDENCE"
    full["advertised_security"][0]["features"]["akm_suites"]["status"] = "unknown"
    full["advertised_security"][0]["count"] = 1000
    assert evidence_quality(full)["status"] == "PARTIAL_EVIDENCE"
    full["conflicting_evidence"] = [{"field": "pmf"}]
    assert evidence_quality(full)["conflict_count"] == 1


def test_live_full_compact_bundle_and_anonymization(tmp_path):
    assessment = synthetic_assessment()
    assessment.capture_context = {"source": "live_capture", "target_bssid": BSSID, "target_channel": 1}
    service = WifiEvidenceService()
    result = service.build_evidence(assessment, BSSID)
    validate(result["full"])
    assert result["full"]["extensions"]["collection"]["source"] == "live_capture"
    destination = service.export_bundle(result["full"], tmp_path, knowledge_enabled=False)
    assert {p.name for p in destination.iterdir()} == {"full_evidence.json", "compact_evidence.json", "retrieved_knowledge.json", "manifest.json"}
    full = json.loads((destination / "full_evidence.json").read_text(encoding="utf-8"))
    validate(full)
    assert BSSID not in json.dumps(full) and "TestAP" not in json.dumps(full)
    assert full["extensions"]["collection"]["target_bssid"] == "02:00:00:00:00:01"
    schema = json.loads(Path("contracts/compact_input.schema.json").read_text())
    jsonschema.validate(json.loads((destination / "compact_evidence.json").read_text()), schema)
    assert json.loads((destination / "retrieved_knowledge.json").read_text()) == []
    manifest = json.loads((destination / "manifest.json").read_text())
    assert manifest["capture_source"] == "live_capture" and manifest["anonymized"]
    with pytest.raises(FileExistsError):
        service.export_bundle(result["full"], tmp_path)


def test_bundle_write_error_does_not_leave_partial_export(tmp_path, monkeypatch):
    full = synthetic_assessment().build(BSSID)
    monkeypatch.setattr("application.wifi_evidence.service.json.dump", Mock(side_effect=OSError("disk full")))
    with pytest.raises(OSError, match="disk full"):
        WifiEvidenceService().export_bundle(full, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_bundle_rejects_path_traversal(tmp_path):
    full = synthetic_assessment().build(BSSID)
    full["assessment_id"] = "../outside"
    with pytest.raises(ValueError, match="safe folder name"):
        WifiEvidenceService().export_bundle(full, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_cancelled_import_and_evidence_do_not_publish(tmp_path):
    cancel = threading.Event(); cancel.set()
    path = tmp_path / "synthetic.pcapng"; path.write_bytes(b"synthetic test")
    reader = SimpleNamespace(read=lambda *args, **kwargs: [synthetic_row()], version="synthetic", unsupported=[])
    service = WifiEvidenceService(reader)
    with pytest.raises(InterruptedError, match="import cancelled"):
        service.inspect_capture(path, cancel)
    with pytest.raises(InterruptedError, match="processing cancelled"):
        service.build_evidence(synthetic_assessment(), BSSID, cancel=cancel)


@pytest.mark.parametrize("payload, error", [(b"bad", "signature"), (b"\x0a\x0d\x0d\x0a", "Truncated")])
def test_reader_invalid_or_truncated_capture(tmp_path, payload, error):
    path = tmp_path / "corrupt.pcapng"
    path.write_bytes(payload)
    with pytest.raises(ValueError, match=error):
        PcapReader.__new__(PcapReader).read(path)


def test_reader_rejects_invalid_json(monkeypatch, tmp_path):
    reader = PcapReader.__new__(PcapReader)
    reader.path, reader.selected = "tshark", []
    path = tmp_path / "synthetic.pcapng"
    path.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(24))
    monkeypatch.setattr("collector.reader.execute", lambda *args: "invalid JSON")
    with pytest.raises(json.JSONDecodeError):
        reader.read(path)


@pytest.mark.parametrize("encap, message", [("1", "link-layer"), (None, "Empty capture")])
def test_reader_rejects_empty_or_ethernet(monkeypatch, tmp_path, encap, message):
    reader = PcapReader.__new__(PcapReader)
    reader.path, reader.selected = "tshark", ["frame.encap_type"]
    path = tmp_path / "synthetic.pcapng"
    path.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(24))
    packets = [] if encap is None else [{"_source": {"layers": {"frame.encap_type": [encap]}}}]
    monkeypatch.setattr("collector.reader.execute", lambda *args: json.dumps(packets))
    with pytest.raises(ValueError, match=message):
        reader.read(path)
