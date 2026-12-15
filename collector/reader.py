"""Only allowlisted metadata leaves the TShark process; no packet payload."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

BASE = ['frame.number','frame.time_epoch','frame.cap_len','frame.len','frame.encap_type','wlan.bssid',
        'wlan.ssid','wlan.fc.type','wlan.fc.subtype','wlan.fc.type_subtype',
        'wlan.fc.protected','wlan.fc.retry','radiotap.channel.freq',
        'radiotap.dbm_antsignal','wlan_radio.frequency','wlan_radio.channel',
        'wlan.ds.current_channel','wlan.fixed.beacon','wlan.fixed.capabilities.privacy',
        'wlan.rsn.version','wlan.rsn.capabilities.mfpc','wlan.rsn.capabilities.mfpr',
        'wlan.wfa.ie.wpa.version','wlan.tag.number','wlan.ext_tag.number',
        'wlan.ht.capabilities','wlan.vht.capabilities','wlan.fixed.auth.alg',
        'wlan.fixed.auth_seq','wlan.fixed.status_code','wlan.fixed.aid',
        'wlan.fixed.reason_code','wlan.fixed.category_code','wlan.fixed.action_code','wlan.ta','wlan.ra',
        'wps.version','wps.wifi_protected_setup_state','wps.config_methods',
        'wps.selected_registrar','wps.device_password_id','wps.ap_setup_locked',
        'wps.ext.version2','wps.selected_registrar_config_methods','wps.rf_bands',
        'wlan.rsn.capabilities','wlan.rsnx','wlan.rsnx.sae_hash_to_element','wlan.rsnx.sae_pk',
        'wlan.ext_tag.he_mac_caps','wlan.ext_tag.he_phy_cap.fbytes',
        'wlan.ext_tag.he_phy_cap.bits_8_to_23','wlan.ext_tag.he_phy_cap.bits_24_to_39',
        'wlan.ext_tag.he_phy_cap.bits_40_to_55','wlan.ext_tag.he_phy_cap.bits_56_to_71',
        'wlan.ext_tag.he_phy_cap.bits_72_to_87']
for prefix in ['wlan.rsn.gcs','wlan.rsn.pcs','wlan.rsn.akms','wlan.rsn.gmcs',
               'wlan.wfa.ie.wpa.mcs','wlan.wfa.ie.wpa.ucs','wlan.wfa.ie.wpa.akms']:
    BASE.extend([prefix+'.oui', prefix+'.type'])

def tool(name):
    found = os.environ.get(name.upper()+'_PATH') or shutil.which(name)
    if not found and os.name == 'nt':
        candidate = Path(os.environ.get('ProgramFiles','C:/Program Files'))/'Wireshark'/f'{name}.exe'
        if candidate.is_file(): found = str(candidate)
    if not found: raise RuntimeError(f'Missing dependency: {name}')
    return found

def execute(args, cancel=None, timeout=120):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(args, stdout=out, stderr=err,
                                env={**os.environ, 'LC_ALL': 'C.UTF-8'} if os.name != 'nt' else None)
        start = time.monotonic()
        try:
            while proc.poll() is None:
                if cancel is not None and cancel.is_set(): raise InterruptedError('Operation cancelled')
                if time.monotonic()-start > timeout: raise TimeoutError('Tool timeout')
                if out.tell() > 256*1024*1024: raise ValueError('Metadata exceeds 256 MiB limit; split capture')
                time.sleep(.05)
            err.seek(0)
            if proc.returncode: raise RuntimeError(err.read(8000).decode('utf8','replace'))
            if out.tell() > 256*1024*1024: raise ValueError('Metadata exceeds 256 MiB limit; split capture')
            out.seek(0)
            return out.read().decode('utf8','replace')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()

class PcapReader:
    def __init__(self):
        self.path = tool('tshark')
        self.version = execute([self.path,'--version']).splitlines()[0]
        fields = execute([self.path,'-G','fields'])
        self.available = {s[2] for line in fields.splitlines() if len(s:=line.split('\t'))>3 and s[0]=='F'}
        # _ws.malformed is a protocol, rather than a registered field.
        protocols = execute([self.path,'-G','protocols'])
        if any('_ws.malformed' in line.split('\t') for line in protocols.splitlines()):
            self.available.add('_ws.malformed')
        self.selected = [f for f in BASE + ['_ws.malformed'] if f in self.available]
        self.unsupported = sorted(set(BASE)-self.available)
        if not {'frame.number','frame.time_epoch','frame.encap_type','wlan.fc.type_subtype','wlan.bssid'} <= self.available:
            raise RuntimeError('TShark lacks required IEEE 802.11 fields')

    def read(self, path, cancel=None):
        path = Path(path).resolve()
        with path.open('rb') as f: magic = f.read(4)
        if magic not in (b'\x0a\x0d\x0d\x0a', b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d'):
            raise ValueError('Invalid PCAP/PCAPNG signature')
        if path.stat().st_size < (28 if magic==b'\x0a\x0d\x0d\x0a' else 24):
            raise ValueError('Truncated capture header')
        args = [self.path,'-n','-r',str(path),'-T','json']
        for field in self.selected: args += ['-e',field]
        packets = json.loads(execute(args,cancel))
        rows = [p['_source']['layers'] for p in packets]
        encapsulations = {int(value, 0) for row in rows for value in row.get('frame.encap_type', [])}
        # TShark uses WTAP_ENCAP values, not libpcap DLT numbers.
        if not rows:
            raise ValueError('Empty capture: NO_EVIDENCE; check adapter, target channel and duration')
        if not encapsulations or not encapsulations <= {20, 21, 22, 23, 24, 126}:
            raise ValueError('Capture link-layer is not raw IEEE 802.11; Ethernet is not Wi-Fi frame evidence')
        return rows
