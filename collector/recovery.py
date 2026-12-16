"""Adapter recovery entry point; the Collector's existing helper owns all mode changes."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import stat
import time
from types import SimpleNamespace

from .linux import discover_adapters, normalize_frequency_mhz
from .usb_session import exclusive_usb


def diagnostic_path():
    return Path(os.environ.get('XDG_STATE_HOME') or Path.home()/'.local/state') / 'secure-wave/recovery.jsonl'


def adapter_state(interface):
    """Local state only: no IPs, SSIDs, credentials or packet data."""
    path=Path('/sys/class/net')/interface
    state={'present':path.exists()}
    if path.exists():
        for field in ('operstate','flags','type'):
            try: state[field]=(path/field).read_text().strip()
            except OSError: state[field]=None
    return state


class RecoveryJournal:
    def __init__(self, adapter, reason):
        self.adapter=adapter
        self.reason=reason
        self.started=time.monotonic()
        self.records=[]

    def record(self, event, **fields):
        row=dict(timestamp=datetime.now(timezone.utc).isoformat(), monotonic_ns=time.monotonic_ns(),
                 kernel=platform.release(), interface=self.adapter['id'], usb_id=self.adapter.get('usb_id'),
                 device_path=self.adapter.get('device_path'), phy=self.adapter.get('phy'),
                 driver=self.adapter.get('driver'), reason=self.reason, event=event,
                 duration_seconds=round(time.monotonic()-self.started,6), **fields)
        self.records.append(row)
        try:
            path=diagnostic_path();path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            info=path.parent.stat()
            if info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
                return
            fd=os.open(path, os.O_CREAT|os.O_APPEND|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            try:
                os.fchmod(fd,0o600)
                os.write(fd,(json.dumps(row,allow_nan=False)+'\n').encode())
            finally: os.close(fd)
        except OSError:
            # Logging failure must not destroy already acquired evidence.
            pass


def validate_adapter(adapter, cancel):
    if not adapter or adapter.get('bus')!='USB':
        raise ValueError('Select a valid USB Wi-Fi adapter. Internal adapters cannot be recovered.')
    current=next((a for a in discover_adapters(cancel) if a['id']==adapter['id']),None)
    if current is None:
        raise ValueError('Selected USB was removed. Reconnect it and Refresh Adapters.')
    if (current['bus']!='USB' or not current.get('monitor_supported') or
            any(current.get(k)!=adapter.get(k) for k in ('device_path','phy','mac'))):
        raise ValueError('USB identity changed. Refresh Adapters before recovery.')
    return current


def _recover_adapter(adapter, target, cancel, report=lambda message:None, *, allow_reinitialize=False, reason="adapter_health"):
    """At most three RX checks: initial, soft restart, interface recreation.

    No assessment, raw capture, USB reset or module reload is created here.
    """
    from .live import LiveCapture
    if not adapter or adapter.get('bus')!='USB':
        raise ValueError('Select a valid USB Wi-Fi adapter. Internal adapters cannot be recovered.')
    with exclusive_usb(adapter['id']):
        current=validate_adapter(adapter,cancel)
        if cancel.is_set(): raise InterruptedError('Adapter recovery cancelled')
        # Recovery checks adapter reception, never availability of a remembered AP.
        channels=current.get('channels',[])
        if not channels: raise ValueError('No enabled recovery test channel')
        hint=getattr(target,'metadata',{}).get('frequency_mhz')
        frequency=hint if hint in {c['frequency_mhz'] for c in channels} else channels[0]['frequency_mhz']
        target=SimpleNamespace(interface_id=current['id'],bssid=None,metadata={'frequency_mhz':frequency})
        collector=LiveCapture()
        return collector.verify_reception(current,target,cancel,report,allow_reinitialize=allow_reinitialize, reason=reason)


def failure_outcome(exc):
    if getattr(exc,'recovery_outcome',None): return exc.recovery_outcome
    measured=getattr(exc,'usb_reception',{}).get('outcome')
    if measured: return measured
    if isinstance(exc,InterruptedError): return 'cancelled'
    text=str(exc).lower()
    if 'ap no longer available' in text or 'no beacon candidate' in text: return 'ap_unavailable'
    if 'ap changed channel' in text: return 'ap_channel_changed'
    if 'dumpcap' in text or 'capture reduction' in text: return 'capture_process_error'
    if 'busy' in text or 'in use' in text or 'active packet capture' in text: return 'adapter_busy'
    if 'removed' in text or 'identity changed' in text: return 'adapter_changed'
    return 'preflight_or_helper_error'


def recover_adapter(adapter, target, cancel, report=lambda message:None, *, allow_reinitialize=False, reason="adapter_health"):
    if reason not in ('adapter_health','scan_health','manual_recovery'): raise ValueError('Invalid recovery reason')
    journal=RecoveryJournal(adapter or {'id':'unselected'},reason)
    journal.record('requested',level=1,attempt=0)
    try:
        result=_recover_adapter(adapter,target,cancel,report,allow_reinitialize=allow_reinitialize, reason=reason)
    except Exception as exc:
        journal.record('failed',success=False,error_type=type(exc).__name__,
                       outcome=failure_outcome(exc))
        raise
    note_rx_state(adapter['id'],False)
    journal.record('finished',**result)
    return result


_degraded=set()
_health_loaded=set()

def note_rx_state(interface, degraded):
    _health_loaded.add(interface)
    if degraded: _degraded.add(interface)
    else: _degraded.discard(interface)


def needs_recovery(interface):
    if interface not in _health_loaded:
        _health_loaded.add(interface)
        try:
            with diagnostic_path().open('rb') as f:
                f.seek(0,2);size=f.tell();f.seek(max(0,size-65536))
                rows=f.read().decode(errors='replace').splitlines()
            for line in rows:
                try: row=json.loads(line)
                except ValueError: continue
                if not isinstance(row,dict) or row.get('interface')!=interface: continue
                delta=row.get('rx_delta')
                positive=isinstance(delta,(int,float)) and delta>0
                if row.get('event')=='failed' and row.get('outcome') in ('rx_silent','rx_counter_unavailable'):
                    _degraded.add(interface)
                elif row.get('event')=='main_capture_start' or (row.get('event')=='rx_check' and (row.get('success') or positive)):
                    _degraded.discard(interface)
        except OSError: pass
    return interface in _degraded


def scan_with_recovery(interface, cancel, report=lambda message:None):
    from .linux import scan, discover_adapters
    with exclusive_usb(interface):
        adapter=next((a for a in discover_adapters(cancel) if a['id']==interface),None)
        if adapter is None or adapter['bus']!='USB': raise ValueError('Select a valid USB adapter')
        # Historical Monitor failures are advisory, never a reason to elevate a scan.
        report('Scanning Wi-Fi networks...')
        result=scan(interface,cancel)
        if needs_recovery(interface):
            result.warnings.append('Previous Monitor RX failure: Assessment will verify reception and recover if needed.')
        result.warnings.append('Managed scan does not verify future Monitor reception.')
        return result
