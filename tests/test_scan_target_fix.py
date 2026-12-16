"""Scan/target boundaries: no RF or privileged commands."""
import io
from types import SimpleNamespace as NS
from unittest.mock import Mock
from threading import Event
import pytest
from collector import live,recovery,linux
from collector.usb_session import exclusive_usb

B='02:11:22:33:44:55'
@pytest.fixture
def selected():
    adapter=dict(id='wlx123',bus='USB',device_path='/usb/1',phy='phy1',mac='mac',monitor_supported=True,
                 channels=[{'frequency_mhz':2412,'channel':1},{'frequency_mhz':2447,'channel':8}])
    return adapter,NS(interface_id='wlx123',bssid=B.upper(),metadata={'frequency_mhz':2412,'channel':1})

@pytest.mark.parametrize('case',['first_missing','never_seen','uppercase','moved','other_same_ssid'])
def test_bounded_managed_target_observation(monkeypatch,selected,case):
    adapter,target=selected
    ap=NS(bssid=B,metadata={'frequency_mhz':2447 if case=='moved' else 2412})
    lists=[[],[ap]] if case=='first_missing' else [[],[]] if case in ('never_seen','other_same_ssid') else [[ap]]
    if case=='other_same_ssid':lists=[[NS(bssid='02:00:00:00:00:09',metadata={'frequency_mhz':2412})]]*2
    scan=Mock(side_effect=[NS(interfaces=[adapter],access_points=aps) for aps in lists]);monkeypatch.setattr(live,'scan',scan)
    frequency=live.LiveCapture()._verify_target(adapter,target,2412,Event())
    assert scan.call_count==len(lists) and target.bssid==B
    assert frequency==(2447 if case=='moved' else 2412)
    assert target.metadata['channel']==(8 if case=='moved' else 1)


def test_scan_stale_diagnostics_cannot_elevate(monkeypatch,selected):
    a,_=selected;monkeypatch.setattr(linux,'discover_adapters',lambda *_:[a]);recovery.note_rx_state(a['id'],True)
    result=NS(warnings=[],access_points=[])
    scan=Mock(return_value=result);privilege=Mock(side_effect=AssertionError('must not elevate'))
    monkeypatch.setattr(linux,'scan',scan);monkeypatch.setattr(recovery,'recover_adapter',privilege)
    assert recovery.scan_with_recovery(a['id'],Event()) is result
    privilege.assert_not_called();scan.assert_called_once()

@pytest.mark.parametrize('code',[126,127])
def test_polkit_cancel_releases_usb_and_allows_retry(monkeypatch,selected,code):
    a,target=selected;c=live.LiveCapture();monkeypatch.setattr(c,'_verify_target',Mock())
    monkeypatch.setattr(live,'HELPER',NS(is_file=lambda:True,stat=lambda:NS(st_uid=0,st_mode=0o644)))
    monkeypatch.setattr(live,'tool',lambda n:n)
    lease=Mock(stdin=io.BytesIO(),stdout=io.BytesIO(),returncode=code);lease.poll.return_value=code;lease.wait.return_value=code
    monkeypatch.setattr(live.subprocess,'Popen',Mock(return_value=lease))
    with pytest.raises(InterruptedError,match='Authorization'):c.run(a,target,60,__import__('pathlib').Path('/tmp/not-created-scan-target-test.pcapng'),Event())
    assert not c.active and lease.stdin.closed
    with exclusive_usb(a['id']):pass

@pytest.mark.parametrize('age,identity_match,available',[(0,True,True),(11,True,False),(0,False,False)])
def test_latest_scan_hint_is_bounded_and_identity_bound(monkeypatch,selected,age,identity_match,available):
    import time
    adapter,target=selected
    identity=tuple(adapter.get(k) for k in ('device_path','phy','mac'))
    linux._recent_targets[adapter['id']]=(time.monotonic()-age,identity if identity_match else ('other','phy9','other'),{B:{'frequency_mhz':2412,'channel':1}})
    hint=linux.recent_target(adapter,B.upper())
    assert (hint is not None)==available


def test_scan_miss_then_real_readiness_continues_same_session(monkeypatch,selected,tmp_path):
    from queue import Queue
    adapter,target=selected
    scan=Mock(return_value=NS(interfaces=[adapter],access_points=[]));monkeypatch.setattr(live,'scan',scan)
    q=Queue();q.put(b'READY\n')
    stdin=Mock()
    def close():q.put(b'RESTORED\n');q.put(None)
    stdin.close.side_effect=close
    stdout=Mock();stdout.__iter__=lambda _:iter(q.get,None)
    helper=Mock(stdin=stdin,stdout=stdout,returncode=0);helper.poll.return_value=None
    launch=Mock(return_value=helper);monkeypatch.setattr(live.subprocess,'Popen',launch)
    monkeypatch.setattr(live,'HELPER',NS(is_file=lambda:True,stat=lambda:NS(st_uid=0,st_mode=0o644)))
    monkeypatch.setattr(live,'tool',lambda n:n);monkeypatch.setattr(live,'receive_count',Mock(side_effect=[1,4]))
    c=live.LiveCapture();dump=Mock(return_value=20);monkeypatch.setattr(c,'_dumpcap',dump)
    readiness=Mock(return_value=1);monkeypatch.setattr(c,'_metadata_probe',readiness)
    c.run(adapter,target,60,tmp_path/'capture.pcapng',Event())
    assert scan.call_count==2 and launch.call_count==1
    assert [v.kwargs['phase'] for v in dump.call_args_list]==['capture']
    assert readiness.call_args.args[1]==2412 and readiness.call_args.args[3]==B
    stdin.write.assert_not_called()  # No mode restoration or scan between verified Beacon and capture.
    assert c.restoration_confirmed


def test_changed_frequency_updates_collection_provenance(tmp_path,monkeypatch):
    from application.wifi_evidence import workflow
    adapter={'id':'wlx123','bus':'USB'}
    ap=NS(interface_id='wlx123',bssid=B,ssid='test',metadata={'frequency_mhz':2412,'channel':1})
    def capture(adapter,target,duration,path,cancel,report):
        target.metadata.update(frequency_mhz=2447,channel=8);path.write_bytes(b'not a publishable capture')
    def inspect(path,cancel,context):
        assert context['frequency_mhz']==2447 and context['target_channel']==8
        raise ValueError('stop: context checked, no evidence fabricated')
    monkeypatch.setattr(workflow.LiveCapture,'run',staticmethod(capture))
    monkeypatch.setattr(workflow.WifiEvidenceService,'inspect_capture',staticmethod(inspect))
    with pytest.raises(ValueError,match='context checked'):
        workflow.assess(adapter,ap,Event(),lambda _:None,root=tmp_path)
    assert not list(tmp_path.rglob('manifest.json'))
