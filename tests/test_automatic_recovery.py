"""Policy and session tests; no real radio operations."""
from copy import deepcopy
import threading
from types import SimpleNamespace
from unittest.mock import Mock
import pytest
from collector import recovery, linux, live
from application.wifi_evidence import workflow
from collector.connected import ConnectedRequest
from tests.test_connected_partial import AP, USB, SECRET, verified
from tests.test_assessment_workflow import offline

@pytest.fixture(autouse=True)
def private_state(tmp_path,monkeypatch):
    monkeypatch.setenv('XDG_STATE_HOME',str(tmp_path/'state'))
    monkeypatch.setattr(recovery,'_degraded',set())
    monkeypatch.setattr(recovery,'_health_loaded',set())


def test_recovery_ignores_vanished_selected_ap(monkeypatch):
    a=dict(id='wlx123',bus='USB',device_path='/usb/1',phy='phy1',mac='mac',monitor_supported=True,channels=[{'frequency_mhz':2447}])
    monkeypatch.setattr(recovery,'validate_adapter',lambda *_:a)
    verify=Mock(return_value={'success':True});monkeypatch.setattr(live.LiveCapture,'verify_reception',verify)
    recovery.recover_adapter(a,SimpleNamespace(bssid='missing',metadata={'frequency_mhz':2447}),threading.Event())
    assert verify.call_args.args[1].bssid is None
    assert verify.call_args.args[1].metadata['frequency_mhz']==2447


@pytest.mark.parametrize('degraded,failed',[(False,False),(True,False),(True,True)])
def test_scan_without_ap_fast_path_or_bounded_health(monkeypatch,degraded,failed):
    a={'id':'wlx123','bus':'USB'}
    monkeypatch.setattr(linux,'discover_adapters',lambda *_:[a])
    result=SimpleNamespace(warnings=[])
    scan=Mock(return_value=result);monkeypatch.setattr(linux,'scan',scan)
    check=Mock(side_effect=ValueError('RX silent') if failed else None)
    monkeypatch.setattr(recovery,'recover_adapter',check)
    recovery.note_rx_state(a['id'],degraded)
    assert recovery.scan_with_recovery(a['id'],threading.Event()) is result
    assert scan.call_count==1 and check.call_count==0
    if degraded:assert any('Previous Monitor RX failure' in x for x in result.warnings)


@pytest.mark.parametrize('choice', [None,'cancel','retry'])
def test_complete_default_does_not_connect_without_passive(tmp_path,monkeypatch,choice):
    capture=Mock()
    def fail(self,*args):self.restoration_confirmed=True;capture();raise ValueError('RX unavailable')
    monkeypatch.setattr(workflow.LiveCapture,'run',fail)
    connect=Mock(return_value=verified());monkeypatch.setattr(workflow,'connect_usb',connect)
    spec=ConnectedRequest(SECRET)
    kwargs={} if choice is None else {'decide_partial':lambda _:choice}
    with pytest.raises(ValueError if choice is None else InterruptedError):workflow.assess(USB,AP,threading.Event(),lambda _:None,root=tmp_path,connected_request=spec,**kwargs)
    connect.assert_not_called();assert not spec.secret
    assert capture.call_count==(2 if choice=='retry' else 1)
    assert not list(tmp_path.rglob('manifest.json'))


def test_generic_beacon_check_does_not_verify_old_target(monkeypatch):
    c=live.LiveCapture();a={'id':'wlx123','channels':[{'frequency_mhz':2447}]}
    monkeypatch.setattr(recovery,'validate_adapter',lambda *_:a)
    target=Mock();target.bssid=None
    target_check=Mock();monkeypatch.setattr(c,'_verify_target',target_check)
    c._verify_rx_context(a,target,2447,threading.Event());target_check.assert_not_called()


def test_worker_decision_cancel_does_not_deadlock():
    from gui.workers import Worker
    worker=Worker(Mock());result=[]
    t=threading.Thread(target=lambda:result.append(worker.ask(lambda:'partial')));t.start();worker.cancel.set();t.join(2)
    assert not t.is_alive() and result==['cancel']


@pytest.mark.parametrize('damage',['hash','target','frequency','provenance'])
def test_output_gate_rejects_inconsistent_evidence(offline,tmp_path,damage):
    from tests.test_assessment_workflow import USB as adapter, AP as target
    result=workflow.assess(adapter,target,threading.Event(),lambda _:None,root=tmp_path)
    data=deepcopy({k:result[k] for k in ('full','compact','knowledge','quality')})
    if damage=='hash':data['full']['capture_metadata']['sha256']='0'*64
    elif damage=='target':data['full']['target_network']['bssid']='02:00:00:00:00:09'
    elif damage=='frequency':data['full']['target_network']['frequency_mhz']=2462
    else:data['full']['extensions']['collection']['frequency_mhz']=2462
    with pytest.raises(ValueError):workflow.validate_output(data,result['folder']/'capture.pcapng',target)


def test_generic_beacon_failure_is_not_missing_selected_ap():
    from collector.usb_session import ReceptionUnavailable
    error=ReceptionUnavailable([12],targeted=False)
    assert error.usb_reception['outcome']=='beacon_not_observed'
    assert 'target Beacon' not in str(error)


def test_metadata_probe_allowlists_only_beacon_identity_and_frequency(monkeypatch):
    from collector import reader
    run=Mock(return_value='02:11:22:33:44:55\t2447\n02:11:22:33:44:66\t2412\ninvalid\t2447\n')
    monkeypatch.setattr(reader,'execute',run);monkeypatch.setattr(live,'tool',lambda x:x)
    assert live.LiveCapture()._metadata_probe({'id':'wlx123'},2447,threading.Event())==1
    args=run.call_args.args[0]
    assert [args[i+1] for i,v in enumerate(args) if v=='-e']==['wlan.bssid','radiotap.channel.freq']
    assert '-w' not in args


def test_worker_dialog_exception_defaults_to_cancel_and_finishes():
    import time
    from gui.workers import Worker
    callbacks=[];widget=Mock();widget.after.side_effect=lambda delay,cb:callbacks.append(cb) or 'id'
    worker=Worker(widget);done=Mock();error=Mock()
    def broken():raise RuntimeError('dialog unavailable')
    worker.start(lambda:worker.ask(broken),done,error)
    deadline=time.monotonic()+2
    while worker.busy and time.monotonic()<deadline:
        if callbacks:callbacks.pop(0)()
        time.sleep(.005)
    assert not worker.busy
    done.assert_called_once_with('cancel');error.assert_not_called()
