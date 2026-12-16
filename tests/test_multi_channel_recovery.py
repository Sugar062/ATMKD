"""All enabled 2.4 GHz fixture frequencies; no RF or privileged commands."""
import io
from queue import Queue
from threading import Event
from types import SimpleNamespace as NS
from unittest.mock import Mock
import pytest
from collector import linux, live
from scripts import linux_monitor_helper as helper
from tests.test_linux_collector import helper_commands, TPLINK_PHY

CHANNELS = linux.phy_info(TPLINK_PHY)['channels']

@pytest.mark.parametrize('channel', CHANNELS, ids=lambda c: str(c['frequency_mhz']))
def test_helper_current_frequency_on_every_soft_and_interface_restart(monkeypatch, helper_commands, channel):
    calls, base = helper_commands
    f = channel['frequency_mhz']
    def run(name, *args):
        if args == ('phy', 'phy1', 'info'):
            return TPLINK_PHY
        return base(name, *args).replace('channel 1 (2412 MHz)', f"channel {channel['channel']} ({f} MHz)")
    monkeypatch.setattr(helper, 'run', run)
    monkeypatch.setattr(helper, 'wait_command', Mock(side_effect=[b'R', b'A', b'I', b'A', b'']))
    idle = Mock(); recreate = Mock()
    monkeypatch.setattr(helper, 'verify_idle', idle)
    monkeypatch.setattr(helper, 'supports_interface_recreation', Mock(return_value=True))
    monkeypatch.setattr(helper, 'reinitialize_interface', recreate)
    helper.lease('wlx123', f, 60)  # normal Assessment session, not a second recovery helper
    recreate.assert_called_once()
    assert idle.call_count == 2  # before recreation and after final cleanup
    assert [args[-1] for name, args in calls if name == 'iw' and 'freq' in args] == [str(f)] * 3
    assert not any('wlp2s0' in args for _, args in calls)


@pytest.mark.parametrize('channel', CHANNELS, ids=lambda c: str(c['frequency_mhz']))
def test_automatic_rx_zero_reuses_current_frequency_and_same_session(monkeypatch, tmp_path, channel):
    q = Queue(); q.put(b'READY\n')
    stdin = Mock()
    stdin.write.side_effect = lambda c: q.put(b'MANAGED\n' if c in (b'R', b'I') else b'READY\n')
    def close():
        q.put(b'RESTORED\n'); q.put(None)
    stdin.close.side_effect = close
    stdout = Mock(); stdout.__iter__ = lambda _: iter(q.get, None)
    lease = Mock(stdin=stdin, stdout=stdout, returncode=0); lease.poll.return_value = None
    launch = Mock(return_value=lease)
    monkeypatch.setattr(live.subprocess, 'Popen', launch)
    monkeypatch.setattr(live, 'tool', lambda n: n)
    monkeypatch.setattr(live, 'receive_count', Mock(side_effect=[0, 0, 0, 0, 0, 10]))
    c = live.LiveCapture()
    context = Mock(); monkeypatch.setattr(c, '_verify_rx_context', context)
    sequence = []
    def readiness(*args):
        sequence.append(('readiness',stdin.write.call_count))
        return [0,0,1][len(sequence)-1]
    def capture(*args,**kw):
        sequence.append((kw['phase'],stdin.write.call_count));return 30
    monkeypatch.setattr(c,'_metadata_probe',readiness)
    monkeypatch.setattr(c, '_dumpcap', capture)
    f = channel['frequency_mhz']
    target = NS(bssid='02:11:22:33:44:55', metadata=dict(channel))
    adapter = dict(id='wlx123', phy='phy1', usb_id='2357:010c', driver='rtl8xxxu')
    c._capture_session(adapter, target, f, 60, [], tmp_path/'capture.pcapng', Event(), Mock())
    launch.assert_called_once()
    assert launch.call_args.args[0][-2:] == [str(f), '60']
    assert [x.args[0] for x in stdin.write.call_args_list] == [b'R', b'A', b'I', b'A']
    assert sequence == [('readiness', 0), ('readiness', 2), ('readiness', 4), ('capture', 4)]
    assert [x.args[2] for x in context.call_args_list] == [f, f]
    assert c.restoration_confirmed


def test_helper_rejects_actual_frequency_mismatch_and_disabled(monkeypatch, helper_commands):
    calls, base = helper_commands
    monkeypatch.setattr(helper, 'run', lambda name, *args: TPLINK_PHY if args == ('phy','phy1','info') else base(name,*args))
    with pytest.raises(RuntimeError, match='frequency verification'):
        helper.lease('wlx123', 2437, 60)  # OS stayed at 2412
    assert ('iw', ('dev','wlx123','set','type','managed')) in calls
    with pytest.raises(ValueError, match='unsupported or disabled'):
        helper.frequency_pattern('phy1',2484)
    with pytest.raises(ValueError, match='unsupported or disabled'):
        helper.frequency_pattern('phy1',2500)


def test_consecutive_assessments_do_not_reuse_previous_frequency(monkeypatch,tmp_path):
    c=live.LiveCapture(); frequencies=[]
    monkeypatch.setattr(live,'HELPER',NS(is_file=lambda:True,stat=lambda:NS(st_uid=0,st_mode=0o644)))
    monkeypatch.setattr(live,'tool',lambda n:n)
    monkeypatch.setattr(c,'_verify_target',lambda a,t,f,cancel:f)
    monkeypatch.setattr(c,'_capture_session',lambda a,t,f,*args:frequencies.append(f))
    adapter=dict(id='wlx123',bus='USB')
    for ch in CHANNELS+CHANNELS[::-1]:
        target=NS(interface_id='wlx123',bssid='02:11:22:33:44:55',metadata=dict(ch))
        c.run(adapter,target,60,tmp_path/f"capture-{len(frequencies)}.pcapng",Event())
    assert frequencies==[c['frequency_mhz'] for c in CHANNELS+CHANNELS[::-1]]

@pytest.mark.parametrize('known,delta,expected',[(False,0,[b'R',b'A',b'R',b'A']),(True,None,[b'R',b'A',b'R',b'A']),(True,1,[])])
def test_interface_escalation_is_scoped_and_requires_measured_silence(monkeypatch,known,delta,expected):
    q=Queue();q.put(b'READY\n');stdin=Mock()
    stdin.write.side_effect=lambda x:q.put(b'MANAGED\n' if x in (b'R',b'I') else b'READY\n')
    stdin.close.side_effect=lambda:(q.put(b'RESTORED\n'),q.put(None))
    stdout=Mock();stdout.__iter__=lambda _:iter(q.get,None)
    lease=Mock(stdin=stdin,stdout=stdout,returncode=0);lease.poll.return_value=None
    monkeypatch.setattr(live.subprocess,'Popen',Mock(return_value=lease))
    monkeypatch.setattr(live,'tool',lambda n:n)
    monkeypatch.setattr(live,'receive_count',Mock(side_effect=[None]*6 if delta is None else [n*delta for n in range(6)]))
    c=live.LiveCapture();monkeypatch.setattr(c,'_metadata_probe',Mock(side_effect=[0,0,1]));monkeypatch.setattr(c,'_verify_rx_context',Mock())
    adapter=dict(id='wlx123',phy='phy1',usb_id='2357:010c' if known else 'other',driver='rtl8xxxu')
    target=NS(bssid='02:11:22:33:44:55')
    if delta:
        with pytest.raises(ValueError):c._capture_session(adapter,target,2412,60,None,None,Event(),Mock(),verify_only=True)
    else:c._capture_session(adapter,target,2412,60,None,None,Event(),Mock(),verify_only=True)
    assert [call.args[0] for call in stdin.write.call_args_list]==expected
    assert c.restoration_confirmed


@pytest.mark.parametrize('ch', CHANNELS, ids=lambda c:str(c['frequency_mhz']))
def test_target_metadata_readiness_checks_bssid_and_frequency(monkeypatch,ch):
    from collector import reader
    f=ch['frequency_mhz'];bssid='02:11:22:33:44:55'
    rows=f'{bssid.upper()}\t{f}\n02:11:22:33:44:66\t{f}\n{bssid}\t9999\ninvalid\t{f}\n'
    execute=Mock(return_value=rows);monkeypatch.setattr(reader,'execute',execute)
    monkeypatch.setattr(live,'tool',lambda n:n)
    assert live.LiveCapture()._metadata_probe({'id':'wlx123'},f,Event(),bssid)==1
    args=execute.call_args.args[0]
    assert args[args.index('-f')+1]=='type mgt subtype beacon'
    assert [args[n+1] for n,a in enumerate(args) if a=='-e']==['wlan.bssid','radiotap.channel.freq']
    assert '-w' not in args and args[args.index('-c')+1]=='20000'
