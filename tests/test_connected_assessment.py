"""Offline validation of Connected Assessment. No system bus calls or radio use."""
import json
from pathlib import Path
import subprocess
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from ai_core.egress import validate_capture_egress
from ai_core.input import validate_ai_input
from application.wifi_evidence import workflow
from collector import connected, connected_nm as nm
from collector.connected import ConnectedRequest
from processing.validate_ai_output import validate_ai_output
from tests.wifi_evidence.fixtures import BSSID, synthetic_row

USB = "wlx000000000001"
SECRET = "mock-network-secret-never-store"
TARGET = dict(ssid="MyLab", bssid=BSSID, frequency=2412)
TEST_HOST = "192.0.2.90"
TABLE = 100001


class Bus:
    def __init__(self):
        self.active = False
        self.cleaned = []
        self.profile = None
        self.failure = 0
        self.changed_bssid = None
        self.available = True
        self.open = False
        self.dhcp = True
        self.dns = True
        self.default = False
        self.ap_after_scan = False
        self.scans = []

    def properties(self, path, interface):
        if interface == nm.DEVICE:
            return {"DeviceType": 2, "Interface": USB, "Managed": True,
                    "State": 100 if self.active else 30,
                    "StateReason": [120, self.failure] if self.active and self.failure else [100, 0],
                    "ActiveConnection": "/our-active" if self.active else "/",
                    "Ip4Config": "/ip4" if self.dhcp else "/", "Dhcp4Config": "/dhcp4" if self.dhcp else "/",
                    "Ip6Config": "/", "Dhcp6Config": "/"}
        if interface == nm.WIFI:
            return {"ActiveAccessPoint": "/ap"}
        if interface == nm.AP:
            return {"HwAddress": self.changed_bssid if self.active and self.changed_bssid else BSSID,
                    "Frequency": 2412, "Mode": 2, "Ssid": list(b"MyLab"), "WpaFlags": 0,
                    "LastSeen": int(nm.time.clock_gettime(nm.time.CLOCK_BOOTTIME)),
                    "RsnFlags": 0 if self.open else 0x100, "Flags": 0 if self.open else 1}
        if interface == nm.ACTIVE:
            return {"Devices": ["/usb"], "State": 2, "Default": self.default}
        if interface == nm.NM + ".DnsManager":
            return {"Configuration": [{"interface": "wlp2s0", "nameservers": ["192.0.2.53"]}]}
        if path == "/ip4":
            return {"AddressData": [{"address": "192.0.2.55", "prefix": 24}],
                    "RouteData": [{"dest": "192.0.2.0", "prefix": 24}]}
        if path == "/dhcp4":
            return {"Options": {"routers": "192.0.2.1", "domain_name_servers": "192.0.2.53" if self.dns else "",
                                "captive_portal": "https://example.invalid/"}}
        raise AssertionError((path, interface))

    def call(self, path, interface, method, *args):
        if method == "GetDeviceByIpIface":
            assert args[-1] == (USB,)
            return ("/usb",)
        assert (path, interface, method) == ("/usb", nm.WIFI, "GetAllAccessPoints")
        return (["/ap"] if self.available else [],)

    def scan_ssid(self, device, ssid):
        assert device == "/usb"
        self.scans.append(ssid)
        if self.ap_after_scan:
            self.available = True
        else:
            raise OSError

    def activate(self, profile, device, ap):
        assert (device, ap) == ("/usb", "/ap")
        self.profile = profile
        self.active = True
        return "/our-profile", "/our-active"

    def auth_mode(self, interface, bssid):
        assert (interface, bssid) == (USB, BSSID)
        return "OPEN" if self.open else "WPA2-PSK"

    def verify_secret(self, profile, expected):
        assert profile == "/our-profile" and expected == SECRET

    def cleanup(self, profile, activation):
        self.cleaned.append((profile, activation))
        self.active = False


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(nm, "usb_identity", lambda name, path: name == USB and path == "/usb/path")
    monkeypatch.setattr(nm, "choose_policy", lambda: (TABLE, 9001))
    active_network = [{"dev": "wlp2s0", "gateway": "192.0.2.1"}]
    route = Mock(return_value=active_network)
    monkeypatch.setattr(nm, "ip_json", route)
    return route


def request(*checks, secret=SECRET):
    return dict(interface=USB, device_path="/usb/path", target=TARGET, checks=checks, secret=secret)


@pytest.mark.parametrize("case,outcome", [
    ("personal", "verified"), ("open", "verified"), ("wrong_password", "authentication_unconfirmed"),
    ("unavailable", "ap_unavailable"), ("wrong_bssid", "bssid_or_channel_mismatch"),
    ("no_dhcp", "ip_configuration_unconfirmed"), ("no_dns", "verified"),
    ("wrong_route", "route_guard"), ("refresh_ap", "verified"),
])
def test_network_manager_session_is_usb_bound(offline, case, outcome):
    bus = Bus()
    bus.open = case == "open"
    bus.failure = 7 if case == "wrong_password" else 0
    bus.available = case not in {"unavailable", "refresh_ap"}
    bus.ap_after_scan = case == "refresh_ap"
    bus.changed_bssid = "02:99:11:01:01:01" if case == "wrong_bssid" else None
    bus.dhcp = case != "no_dhcp"
    bus.dns = case != "no_dns"
    bus.default = case == "wrong_route"
    before = json.dumps(offline.return_value)
    if outcome in {"verified", "ip_configuration_unconfirmed"}:
        evidence = nm.collect(bus, request(secret="" if bus.open else SECRET), lambda: False)
        assert evidence["outcome"] == outcome and evidence["link"]["bssid"] == BSSID
        assert evidence["link"]["pmf"] is None and evidence["link"]["cipher"] is None
        assert evidence["network"]["ipv4"]["dns_servers"] == ([] if not bus.dhcp or not bus.dns else ["192.0.2.53"])
    else:
        with pytest.raises(nm.Unavailable, match=outcome):
            nm.collect(bus, request(), lambda: False)
    assert json.dumps(offline.return_value) == before and not bus.active
    assert all(call.args[1:] == ("route", "show", "table", "all", "default") for call in offline.call_args_list)
    if case in {"unavailable", "refresh_ap"}:
        assert bus.scans == [b"MyLab"]
    if bus.profile is None:
        assert not bus.cleaned
        return
    assert bus.cleaned == [("/our-profile", "/our-active")]
    assert bus.profile["connection"]["interface-name"] == ("s", USB)
    assert bus.profile["connection"]["autoconnect"] == ("b", False)
    assert bus.profile["802-11-wireless"]["bssid"] == ("ay", bytes.fromhex(BSSID.replace(":", "")))
    for family in ("ipv4", "ipv6"):
        profile = bus.profile[family]
        assert profile["never-default"] == profile["ignore-auto-dns"] == profile["ignore-auto-routes"] == ("b", True)
        assert profile["routing-rules"][1][0]["oifname"] == ("s", USB)
        assert profile["route-table"] == ("u", TABLE)
    assert "802-11-wireless-security" not in bus.profile  # removed from worker memory after submit
    assert nm.OPTIONS == {"persist": ("s", "volatile"), "bind-activation": ("s", "dbus-client")}


def test_credentials_only_via_child_stdin_and_discarded(monkeypatch, caplog):
    popen = Mock()
    process = popen.return_value
    process.communicate.return_value = (json.dumps(nm.failed("authentication_unconfirmed")).encode(), b"")
    process.returncode = 0
    process.poll.return_value = 0
    monkeypatch.setattr(connected.subprocess, "Popen", popen)
    credential = ConnectedRequest(SECRET)
    assert SECRET not in repr(credential)
    outcome = connected.connect_usb({"id": USB, "device_path": "/usb/path"},
                                    SimpleNamespace(ssid="MyLab", bssid=BSSID, metadata={"frequency_mhz": 2412}),
                                    credential, threading.Event())
    assert SECRET not in repr(popen.call_args) and SECRET not in caplog.text and SECRET not in json.dumps(outcome)
    assert json.loads(process.communicate.call_args.kwargs["input"])["secret"] == SECRET
    assert credential.secret == ""
    assert popen.call_args.kwargs["stderr"] == subprocess.DEVNULL


def test_parent_preserves_cancellation_after_worker_cleanup(monkeypatch):
    cancel = threading.Event()
    process = Mock()
    process.returncode = 0
    process.poll.return_value = 0

    def communicate(**kwargs):
        cancel.set()
        return json.dumps(nm.failed("cancelled")).encode(), b""

    process.communicate.side_effect = communicate
    monkeypatch.setattr(connected.subprocess, "Popen", Mock(return_value=process))
    credential = ConnectedRequest(SECRET)
    with pytest.raises(InterruptedError, match="cancelled"):
        connected.connect_usb({"id": USB, "device_path": "/usb/path"},
                              SimpleNamespace(ssid="MyLab", bssid=BSSID, metadata={"frequency_mhz": 2412}),
                              credential, cancel)
    assert credential.secret == ""


def test_connected_cancel_deactivates_its_own_profile(offline):
    bus = Bus()
    with pytest.raises(InterruptedError):
        nm.collect(bus, request(), lambda: bus.active)
    assert bus.cleaned == [("/our-profile", "/our-active")]
    assert not bus.active


@pytest.mark.parametrize("state,outcome", [(60, "authentication_unconfirmed"), (50, "ap_unavailable")])
def test_waiting_for_authentication_is_not_reported_as_missing_ap(state, outcome):
    bus = Mock()
    bus.properties.return_value = {"StateReason": [state, 0], "ActiveConnection": "/our-active", "Interface": USB}
    now = [0]

    def sleep(seconds):
        now[0] += seconds

    with pytest.raises(nm.Unavailable, match=outcome):
        nm.wait_for_link(bus, "/usb", "/our-active", USB, TARGET, lambda: False,
                         sleep=sleep, clock=lambda: now[0])


def test_transient_need_auth_does_not_abort_supplied_credential():
    bus = Bus()
    bus.active = True
    original = bus.properties
    pending = [True]

    def properties(path, interface):
        result = original(path, interface)
        if interface == nm.DEVICE and pending:
            pending.pop()
            result["StateReason"] = [60, 0]
        return result

    bus.properties = properties
    result, completed = nm.wait_for_link(bus, "/usb", "/our-active", USB, TARGET,
                                          lambda: False, sleep=lambda seconds: None)
    assert completed and result["Interface"] == USB


@pytest.mark.parametrize("value", [SECRET, "replaced-by-an-agent", None])
def test_profile_secret_comparison_never_exports_credentials(value):
    bus = nm.NetworkManager.__new__(nm.NetworkManager)
    bus.call = Mock(return_value=({"802-11-wireless-security": {"psk": value}},))
    if value == SECRET:
        bus.verify_secret("/our-profile", SECRET)
    else:
        with pytest.raises(nm.Unavailable, match="authentication_unconfirmed") as failure:
            bus.verify_secret("/our-profile", SECRET)
        assert SECRET not in str(failure.value)


def test_replaced_secret_cannot_publish_connected_evidence(offline):
    bus = Bus()
    bus.verify_secret = Mock(side_effect=[None, nm.Unavailable("authentication_unconfirmed")])
    with pytest.raises(nm.Unavailable, match="authentication_unconfirmed"):
        nm.collect(bus, request(), lambda: False)
    assert bus.cleaned == [("/our-profile", "/our-active")] and not bus.active


def test_supplied_secret_uses_only_client_bound_volatile_profile():
    profile = nm.profile_settings(USB, b"MyLab", bytes.fromhex(BSSID.replace(":", "")),
                                  "wpa-psk", SECRET, TABLE, 9001)
    assert profile["802-11-wireless-security"]["psk"] == ("s", SECRET)
    assert profile["802-11-wireless-security"]["psk-flags"] == ("u", 0)
    assert profile["802-11-wireless-security"]["wps-method"] == ("u", 1)
    assert nm.OPTIONS == {"persist": ("s", "volatile"), "bind-activation": ("s", "dbus-client")}


def test_profile_removal_does_not_finish_cleanup_before_usb_is_idle(monkeypatch):
    bus = nm.NetworkManager.__new__(nm.NetworkManager)
    bus.session_device = "/usb"
    bus.call = Mock(return_value=([],))
    device_states = iter([110, 30])
    observed = []

    def properties(path, interface):
        if (path, interface) == (nm.ROOT, nm.NM):
            return {"ActiveConnections": []}
        assert path == "/usb"
        if interface == nm.DEVICE:
            state = next(device_states)
            observed.append(state)
            return {"State": state, "ActiveConnection": "/"}
        assert interface == nm.WIFI
        return {"ActiveAccessPoint": "/"}

    bus.properties = properties
    sleep = Mock()
    monkeypatch.setattr(nm.time, "sleep", sleep)
    bus.cleanup("/our-profile", "/our-active")
    assert observed == [110, 30]
    sleep.assert_called_once_with(.1)


def test_enterprise_and_owe_require_supported_credentials(offline):
    bus = Bus()
    original = bus.properties

    def properties(path, interface):
        result = original(path, interface)
        if interface == nm.AP:
            result["RsnFlags"] = 512
        return result

    bus.properties = properties
    with pytest.raises(nm.Unavailable, match="unsupported_security"):
        nm.collect(bus, request(), lambda: False)
    assert bus.profile is None
    with pytest.raises(nm.Unavailable, match="unsupported_security"):
        nm.security_method({"WpaFlags": 0, "RsnFlags": 2048, "Flags": 1})


def test_changed_security_is_rejected_before_activation(offline):
    bus = Bus()
    with pytest.raises(nm.Unavailable, match="security_changed"):
        nm.collect(bus, {**request(), "target": {**TARGET, "methods": ["sae"]}}, lambda: False)
    bus.open = True
    with pytest.raises(nm.Unavailable, match="security_changed"):
        nm.collect(bus, request(), lambda: False)
    assert bus.profile is None and not bus.cleaned


@pytest.mark.parametrize("route_ok", [False, True])
def test_optional_tcp_check_fails_closed_or_binds_usb(monkeypatch, route_ok):
    monkeypatch.setattr(nm, "ip_json", Mock(return_value=[{"dev": USB if route_ok else "wlp2s0", "table": TABLE}]))
    make_socket = MagicMock()
    monkeypatch.setattr(nm.socket, "socket", make_socket)
    assert nm.probe(USB, TABLE, ["192.0.2.55/24"], nm.endpoint(TEST_HOST, 443), 443) == (
        "reachable" if route_ok else "not_assessed"
    )
    if route_ok:
        tcp = make_socket.return_value.__enter__.return_value
        tcp.setsockopt.assert_called_once_with(nm.socket.SOL_SOCKET, nm.socket.SO_BINDTODEVICE, USB.encode() + b"\0")
        tcp.bind.assert_called_once_with(("192.0.2.55", 0))
        tcp.connect.assert_called_once_with((TEST_HOST, 443))
        tcp.send.assert_not_called()
    else:
        make_socket.assert_not_called()


def test_probe_skips_unknown_isolation_policy(offline, monkeypatch):
    probe = Mock()
    monkeypatch.setattr(nm, "probe", probe)
    result = nm.collect(Bus(), request({"kind": "client_isolation", "address": TEST_HOST, "port": 443,
                                        "expected": "unknown"}), lambda: False)
    assert result["checks"][0]["observed"] == "not_assessed"
    probe.assert_not_called()


@pytest.mark.parametrize("scenario", ["passive", "connected", "failed", "cancelled", "mode_failed"])
def test_staged_workflow_and_privacy(monkeypatch, tmp_path, caplog, offline, scenario):
    bus = Bus()
    probe = Mock(return_value="reachable")
    monkeypatch.setattr(nm, "probe", probe)
    sequence = []

    def synthetic_capture(adapter, ap, duration, path, cancel, report):
        sequence.append("capture_restored")
        if scenario == "mode_failed":
            raise RuntimeError("Monitor transition failed")
        path.write_bytes(b"offline fixture")

    def connected_fixture(adapter, ap, spec, cancel):
        assert sequence == ["capture_restored"]
        sequence.append("connected")
        if scenario == "cancelled":
            cancel.set()
            raise InterruptedError("Test cancelled")
        if scenario == "failed":
            return nm.failed("authentication_unconfirmed")
        return nm.collect(bus, request(*spec.checks, secret=spec.take_secret()), cancel.is_set)

    monkeypatch.setattr(workflow.LiveCapture, "run", staticmethod(synthetic_capture))
    monkeypatch.setattr(workflow, "connect_usb", connected_fixture)
    monkeypatch.setattr(workflow, "is_configured", lambda: False)
    reader = Mock(version="test", unsupported=[])
    reader.read.return_value = [synthetic_row()]
    monkeypatch.setattr("application.wifi_evidence.service.PcapReader", lambda: reader)
    ap = SimpleNamespace(bssid=BSSID, ssid="MyLab", interface_id=USB, metadata={"frequency_mhz": 2412, "channel": 1})
    spec = None if scenario == "passive" else ConnectedRequest(SECRET, (
        {"kind": "management_exposure", "address": TEST_HOST, "port": 443, "expected": "blocked"},
    ))
    args = ({"id": USB, "bus": "USB"}, ap, threading.Event(), lambda stage: None)
    if scenario in {"cancelled", "mode_failed"}:
        with pytest.raises((InterruptedError, RuntimeError)):
            workflow.assess(*args, root=tmp_path, connected_request=spec)
        assert spec.secret == "" and not list(tmp_path.rglob("ai_input.json"))
        assert len(list(tmp_path.rglob("failure.json"))) == 1
        if scenario == "mode_failed":
            assert sequence == ["capture_restored"]
        return
    if scenario == "failed":
        with pytest.raises(ValueError,match="Connected evidence unavailable"):
            workflow.assess(*args,root=tmp_path,connected_request=spec)
        assert not list(tmp_path.rglob('manifest.json'))
        assert list(tmp_path.rglob('capture.pcapng')) and spec.secret==''
        return
    result = workflow.assess(*args, root=tmp_path, connected_request=spec)
    folder = result["folder"]
    assert len(list(folder.iterdir())) == 6
    payload = json.loads((folder / "ai_input.json").read_text())
    validate_ai_input(payload, require_context=True)
    validate_capture_egress(payload["evidence"])
    data = payload["evidence"]
    topics = {item["knowledge_id"] for item in payload["knowledge"]}
    assert all(SECRET not in path.read_text() for path in folder.glob("*.json"))
    assert SECRET not in caplog.text
    if scenario == "passive":
        assert sequence == ["capture_restored"] and "connected" not in data
        assert "evidence.connected_limits" not in topics
        assert data["assessment_context"]["contract_version"] == "1.2.0"
        return
    assert spec.secret == "" and data["assessment_context"]["contract_version"] == "1.3.0"
    assert "evidence.connected_limits" in topics
    assert {"network.dhcp", "network.dns", "wifi.negotiated_connection", "network.management_exposure",
            "network.captive_portal"} <= topics
    assert "network.guest_isolation" not in topics
    assert TEST_HOST not in json.dumps(payload) and BSSID not in json.dumps(payload)
    assert TEST_HOST in (folder / "full_evidence.json").read_text()
    from application.wifi_evidence.service import WifiEvidenceService
    exported = WifiEvidenceService().export_bundle(result["full"], tmp_path / "exports")
    assert TEST_HOST not in (exported / "full_evidence.json").read_text()
    finding = dict(id="policy", category="connected_policy", severity="LOW", observation="One endpoint was reachable.",
                   reasoning="The authorized check contradicted the documented policy for this source.",
                   recommendation="Review the policy for this endpoint.", evidence_refs=["connected-management_exposure"],
                   knowledge_refs=["network.management_exposure"], claim={"field": "observed", "value": "reachable"})
    output = dict(schema_version="1.1.0", analysis_status="completed", model="offline", summary="A scoped result.",
                  assessment_id=data["assessment_id"], overall_risk="LOW", evidence_state="PARTIAL",
                  findings=[finding], positive_findings=[], unknown_information=[], limitations=[], rule_disagreements=[])
    validate_ai_output(output, data, payload["knowledge"])
    finding["claim"]["value"] = "refused"
    with pytest.raises(ValueError, match="blocked path"):
        validate_ai_output(output, data, payload["knowledge"])


def test_libnm_accepts_scoped_profile_without_system_bus():
    script = '''
import gi
gi.require_version("NM", "1.0")
from gi.repository import GLib, NM
from collector.connected_nm import NetworkManager, profile_settings
worker = NetworkManager.__new__(NetworkManager)
worker.variant = GLib.Variant
def check(path, interface, method, signature, args):
    variant = GLib.Variant(signature, args)
    profile = NM.SimpleConnection.new_from_dbus(variant.get_child_value(0))
    assert profile.verify()
    # Secret is memory-owned by the strictly volatile profile; NOT_SAVED would
    # request another credential from an unrelated desktop agent.
    assert int(profile.get_setting_wireless_security().get_psk_flags()) == 0
    assert int(profile.get_setting_wireless_security().get_wps_method()) == 1
    options = variant.get_child_value(3).unpack()
    assert options == {"persist": "volatile", "bind-activation": "dbus-client"}
    for family in (profile.get_setting_ip4_config(), profile.get_setting_ip6_config()):
        assert family.get_routing_rule(0).get_oifname() == "wlxmock"
        assert family.get_never_default() and family.get_ignore_auto_dns()
    return "/profile", "/active"
worker.call = check
worker.activate(profile_settings("wlxmock", b"Lab", bytes(6), "wpa-psk", "mock-only", 100001, 9001), "/usb", "/ap")
'''
    capability = subprocess.run(["/usr/bin/python3", "-c",
                                 'import gi; gi.require_version("NM", "1.0"); from gi.repository import NM'],
                                capture_output=True)
    if capability.returncode:
        pytest.skip("libnm introspection is optional for this offline serialization test")
    subprocess.run(["/usr/bin/python3", "-c", script], check=True, cwd=Path(__file__).resolve().parents[1])


@pytest.mark.parametrize("is_open", [False, True])
def test_dialog_requires_confirmation_and_enables_password_only_when_needed(is_open):
    import tkinter as tk
    from tkinter import ttk
    from gui.assessment_dialog import assessment_dialog

    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    errors = []
    ap = SimpleNamespace(ssid="Lab", bssid=BSSID, security={"protocol": "Unknown" if is_open else "WPA2"},
                         metadata={"connected_security_hint": "open" if is_open else "personal"})

    def widgets(container):
        for widget in container.winfo_children():
            yield widget
            yield from widgets(widget)

    def choose():
        dialog = root.winfo_children()[0]
        try:
            children = list(widgets(dialog))
            start = next(w for w in children if isinstance(w, ttk.Button) and w.cget("text") == "Start")
            password = next(w for w in children if isinstance(w, ttk.Entry) and w.cget("show") == "*")
            mode = next(w for w in children if isinstance(w, ttk.Combobox) and w.get() == "Passive Assessment")
            consent = next(w for w in children if isinstance(w, ttk.Checkbutton) and "I am authorized" in w.cget("text"))
            assert password.instate(["disabled"])
            start.invoke()
            assert dialog.winfo_exists()  # authorization is required even for Passive
            mode.set("Connected Assessment")
            mode.event_generate("<<ComboboxSelected>>")
            assert password.instate(["disabled"]) is is_open
            if not is_open:
                password.insert(0, SECRET)
            consent.invoke()
            start.invoke()
        except Exception as exc:
            errors.append(exc)
            dialog.destroy()

    try:
        root.after(100, choose)
        duration, spec = assessment_dialog(root, ap, {"id": USB, "description": "Test USB"}, "60")
        assert not errors
        assert duration == 60 and spec.take_secret() == ("" if is_open else SECRET)
    finally:
        root.destroy()
