import threading
from types import SimpleNamespace
from unittest.mock import Mock
import pytest
from collector import recovery, live
from scripts import linux_monitor_helper as helper
from tests.test_linux_collector import helper_commands

@pytest.mark.parametrize('adapter',[None,{}, {'id':'wlp2s0','bus':'Internal'}])
def test_recovery_never_changes_internal_or_missing_selection(adapter,monkeypatch):
    probe=Mock();monkeypatch.setattr(live.LiveCapture,'verify_reception',probe)
    with pytest.raises(ValueError):recovery.recover_adapter(adapter,None,threading.Event())
    probe.assert_not_called()

@pytest.mark.parametrize('case',['unplug','replacement','cancel'])
def test_recovery_validates_identity_and_cancel(case,monkeypatch):
    a=dict(id='wlx123',bus='USB',phy='phy1',mac='mac',device_path='/usb/a',monitor_supported=True)
    monkeypatch.setattr(recovery,'discover_adapters',lambda *_: [] if case=='unplug' else [dict(a,device_path='/usb/b') if case=='replacement' else a])
    event=threading.Event()
    if case=='cancel':event.set()
    with pytest.raises((ValueError,InterruptedError)):recovery.recover_adapter(a,None,event)


def test_recovery_lock_excludes_another_thread(monkeypatch):
    from collector.usb_session import exclusive_usb
    a=dict(id='wlx123',bus='USB');errors=[]
    def other():
        try:recovery.recover_adapter(a,None,threading.Event())
        except RuntimeError as e:errors.append(e)
    with exclusive_usb(a['id']):
        t=threading.Thread(target=other);t.start();t.join(2)
        assert not t.is_alive() and errors


def test_verify_cancel_releases_nested_lease(monkeypatch):
    from collector.usb_session import exclusive_usb
    c=live.LiveCapture();a={'id':'wlx123'};target=SimpleNamespace(bssid='02:11:22:33:44:55',metadata={'frequency_mhz':2412})
    monkeypatch.setattr(c,'_verify_target',Mock(side_effect=InterruptedError('cancel')))
    with exclusive_usb('wlx123'):
        with pytest.raises(InterruptedError):c.verify_reception(a,target,threading.Event(),Mock())
    assert not c.active
    with exclusive_usb('wlx123'):pass


def test_helper_does_not_allow_level2_for_automatic_capture(monkeypatch,helper_commands):
    calls,_=helper_commands
    monkeypatch.setattr(helper,'wait_command',Mock(return_value=b'I'))
    with pytest.raises(ValueError,match='recreation'):helper.lease('wlx123',2412,5)
    assert not any(args[-1:] == ('del',) for _,args in calls)


def test_manual_level2_reuses_same_helper_and_restores(monkeypatch,helper_commands):
    calls,_=helper_commands
    monkeypatch.setattr(helper,'verify_idle',Mock())
    monkeypatch.setattr(helper,'supports_interface_recreation',Mock(return_value=True))
    monkeypatch.setattr(helper,'wait_command',Mock(side_effect=[b'R',b'A',b'I',b'A',b'']))
    recreate=Mock();monkeypatch.setattr(helper,'reinitialize_interface',recreate)
    helper.lease('wlx123',2412,5,recovery=True)
    recreate.assert_called_once()
    assert ('iw',('dev','wlx123','set','type','managed')) in calls


def test_level2_refuses_unvalidated_usb_before_recreation(monkeypatch, helper_commands):
    monkeypatch.setattr(helper, 'wait_command', Mock(side_effect=[b'R', b'A', b'I']))
    recreate = Mock()
    monkeypatch.setattr(helper, 'reinitialize_interface', recreate)
    with pytest.raises(ValueError, match='validated USB and driver'):
        helper.lease('wlx123', 2412, 5)
    recreate.assert_not_called()


@pytest.mark.parametrize(('product', 'driver', 'supported'), [
    ('010c', 'rtl8xxxu', True), ('010d', 'rtl8xxxu', False), ('010c', 'other', False),
])
def test_level2_scope_uses_usb_device_and_driver(tmp_path, product, driver, supported):
    device = tmp_path / 'usb' / 'interface'
    device.mkdir(parents=True)
    (device.parent / 'idVendor').write_text('2357\n')
    (device.parent / 'idProduct').write_text(product + '\n')
    driver_path = tmp_path / driver
    driver_path.mkdir()
    (device / 'driver').symlink_to(driver_path, target_is_directory=True)
    assert helper.supports_interface_recreation(str(device)) is supported


def test_journal_contains_metadata_only(tmp_path,monkeypatch):
    monkeypatch.setenv('XDG_STATE_HOME',str(tmp_path))
    j=recovery.RecoveryJournal(dict(id='wlx123',driver='test'),'manual_recovery')
    j.record('rx_check',level=1,attempt=1,rx_delta=0,beacons=0,success=False)
    text=recovery.diagnostic_path().read_text()
    assert 'rx_delta' in text and 'password' not in text and 'psk' not in text
    assert recovery.diagnostic_path().stat().st_mode & 0o777 == 0o600

@pytest.mark.parametrize('kind,proto,iface,expected',[('2','890d','3',False),('3','0003','3',True),('3','0800','3',True),('3','0003','2',False)])
def test_capture_guard_distinguishes_nm_socket(tmp_path,monkeypatch,kind,proto,iface,expected):
    from pathlib import Path
    (tmp_path/'ifindex').write_text('3')
    packet=tmp_path/'packet';packet.write_text(f'sk RefCnt Type Proto Iface R Rmem User Inode\nx 3 {kind} {proto} {iface} 1 0 0 99\n')
    real=Path
    monkeypatch.setattr(helper,'Path',lambda s: tmp_path if s=='/sys/class/net' else packet if s=='/proc/net/packet' else real(s))
    (tmp_path/'wlx123').mkdir();(tmp_path/'wlx123'/'ifindex').write_text('3')
    assert helper.packet_capture_present('wlx123') is expected

@pytest.mark.parametrize('counts,rx,commands',[
    ([1],0,[]),([0,1],0,[b'R',b'A']),([0,0,1],0,[b'R',b'A',b'I',b'A']),
    ([0,0,0],0,[b'R',b'A',b'I',b'A']),([0],1,[]),([0,0],None,[b'R',b'A']),
])
def test_manual_rx_engine_bounded_levels(monkeypatch,counts,rx,commands):
    from queue import Queue
    queue=Queue();queue.put(b'READY\n')
    stdin=Mock();stdin.write.side_effect=lambda c:queue.put(b'MANAGED\n' if c in (b'R',b'I') else b'READY\n')
    def close():queue.put(b'RESTORED\n');queue.put(None)
    stdin.close.side_effect=close
    stdout=Mock();stdout.__iter__=lambda _:iter(queue.get,None)
    lease=Mock(stdin=stdin,stdout=stdout,returncode=0);lease.poll.return_value=None
    monkeypatch.setattr(live.subprocess,'Popen',Mock(return_value=lease))
    monkeypatch.setattr(live,'receive_count',Mock(side_effect=[None]*6 if rx is None else [i*rx for i in range(6)]))
    monkeypatch.setattr(live,'tool',lambda x:x)
    c=live.LiveCapture();monkeypatch.setattr(c,'_metadata_probe',Mock(side_effect=counts));monkeypatch.setattr(c,'_verify_target',Mock())
    target=SimpleNamespace(bssid='02:11:22:33:44:55')
    if counts[-1]:
        r=c._capture_session({'id':'wlx123','phy':'phy1'},target,2412,5,None,None,threading.Event(),Mock(),manual=True,verify_only=True)
        assert r['level']==(2 if len(counts)==3 else 1)
    else:
        with pytest.raises(ValueError):c._capture_session({'id':'wlx123','phy':'phy1'},target,2412,5,None,None,threading.Event(),Mock(),manual=True,verify_only=True)
    assert [call.args[0] for call in stdin.write.call_args_list]==commands
    assert c.restoration_confirmed and stdin.close.called


def test_level2_refuses_changed_snapshot_before_mutation(monkeypatch):
    monkeypatch.setattr(helper,'snapshot',lambda _: {'device':'replacement'})
    change=Mock();monkeypatch.setattr(helper,'run',change)
    with pytest.raises(RuntimeError,match='state changed'):helper.reinitialize_interface('wlx123',{'device':'original'})
    change.assert_not_called()


def test_level2_failed_add_rolls_back_on_same_radio(tmp_path,monkeypatch):
    from pathlib import Path
    net=tmp_path/'net';net.mkdir();iface=net/'wlx123';iface.mkdir()
    usb=tmp_path/'usb';usb.mkdir();phys=tmp_path/'phys';(phys/'phy8').mkdir(parents=True)
    (phys/'phy8'/'device').symlink_to(usb,target_is_directory=True)
    original=dict(device=str(usb),phy='phy8',mac='02:11:22:33:44:66')
    monkeypatch.setattr(helper,'snapshot',lambda _: original)
    real=Path;monkeypatch.setattr(helper,'Path',lambda s: net if s=='/sys/class/net' else phys if s=='/sys/class/ieee80211' else real(s))
    adds=[]
    def run(name,*args):
        if args==('dev',):return 'phy#8\n'
        if args==('dev','wlx123','del'):iface.rmdir()
        if 'add' in args:
            adds.append(args)
            if len(adds)==1:raise RuntimeError('add failed')
            iface.mkdir()
        return ''
    monkeypatch.setattr(helper,'run',run);restore=Mock();monkeypatch.setattr(helper,'restore',restore)
    with pytest.raises(RuntimeError,match='add failed'):helper.reinitialize_interface('wlx123',original)
    assert len(adds)==2 and iface.exists()
    restore.assert_called_once_with('wlx123',original)
