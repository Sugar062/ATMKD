import hashlib
import json
from copy import deepcopy
from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4
from .classification import first, statistics
from .management import management_event
from .normalization import number, decode_ssid, band, bssid
from .scope import CAPTURE_LIMITATIONS, SHARING_LIMITATION
from .security import extract, capabilities, feature

def digest(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()


def connected_only_full(ap, passive_failure):
    """Record the selected target and absence of a passive source without making a capture."""
    ssid = {'status': 'known' if ap.ssid else 'hidden', 'value': ap.ssid or None, 'hex': None}
    return {
        'schema_version': '1.0.0', 'assessment_id': 'assessment_' + uuid4().hex,
        'created_at': datetime.now(timezone.utc).isoformat(), 'assessment_mode': 'connected_only',
        'target_network': {'bssid': bssid(ap.bssid), 'ssid': ssid, 'channel': None, 'frequency_mhz': None,
                           'band': None, 'rssi_dbm': None, 'advertisement_count': 0},
        'capture_metadata': {'sha256': None, 'tshark_version': None, 'start_epoch': None, 'end_epoch': None,
                             'duration_seconds': None, 'unsupported_fields': [], 'truncated_frames': None,
                             'malformed_frames': None, 'scope': 'selected_bssid'},
        'data_sources': [{'id': 'connected-link', 'kind': 'local_connection', 'sha256': None}],
        'advertised_security': [], 'observed_connection_security': {'status': 'unknown', 'events': [],
                                                                    'negotiated_security': feature(status='unknown')},
        'wireless_capabilities': {'variant_refs': []},
        'radio_environment': {'frequency_mhz': [], 'rssi_dbm': {'min': None, 'max': None, 'samples': 0},
                              'source_id': None, 'frame_numbers': []},
        'frame_statistics': {'target_bssid': statistics([]), 'scope_note': 'No passive capture evidence'},
        'evidence_references': [], 'missing_information': [{'field': 'advertised_security', 'reason': 'not_observed'}],
        'conflicting_evidence': [], 'capture_limitations': list(CAPTURE_LIMITATIONS),
        'privacy': {'anonymized': False, 'scope': 'selected_bssid', 'raw_payload_included': False},
        'extensions': {'collection': {'source': 'local_connection'}, 'passive_failure': passive_failure},
    }

class Assessment:
    def __init__(self,rows,source=None,reader=None,mode='import_capture'):
        self.rows=rows
        self.mode=mode
        times=[float(first(r,'frame.time_epoch')) for r in rows if first(r,'frame.time_epoch')]
        self.metadata={'sha256':digest(source) if source else None,'tshark_version':reader.version if reader else 'synthetic',
                       'start_epoch':min(times) if times else None,'end_epoch':max(times) if times else None,
                       'duration_seconds':max(times)-min(times) if times else None,
                       'unsupported_fields':reader.unsupported if reader else [],
                       'truncated_frames':sum((number(first(r,'frame.cap_len')) or 0)<(number(first(r,'frame.len')) or 0) for r in rows),
                       'malformed_frames':sum('_ws.malformed' in r for r in rows)}
        self.stats=statistics(rows)
        if not self.stats['ieee80211_frames']: raise ValueError('No IEEE 802.11 frames in capture')

    def access_points(self):
        aps={}
        for r in self.rows:
            if number(first(r,'wlan.fc.type_subtype')) not in (5,8): continue
            try: key=bssid(first(r,'wlan.bssid'))
            except ValueError: continue
            ssid=decode_ssid(first(r,'wlan.ssid'))
            freq=number(first(r,'wlan_radio.frequency') or first(r,'radiotap.channel.freq'))
            item=aps.setdefault(key,{'bssid':key,'ssid':ssid,'channel':None,'frequency_mhz':None,'band':None,'rssi_dbm':None,'advertisement_count':0})
            if ssid['status']=='known': item['ssid']=ssid
            item.update(channel=number(first(r,'wlan.ds.current_channel') or first(r,'wlan_radio.channel')),
                        frequency_mhz=freq,band=band(freq),rssi_dbm=number(first(r,'radiotap.dbm_antsignal')))
            item['advertisement_count']+=1
        return list(aps.values())

    def build(self,target):
        target=bssid(target)
        ap=next((a for a in self.access_points() if a['bssid']==target),None)
        if ap is None: raise ValueError('Target has no Beacon/Probe Response evidence')
        rows=[r for r in self.rows if (first(r,'wlan.bssid') or '').lower()==target]
        metadata=deepcopy(self.metadata)
        times=[float(first(r,'frame.time_epoch')) for r in rows]
        metadata.update(start_epoch=min(times),end_epoch=max(times),duration_seconds=max(times)-min(times),
                        truncated_frames=sum((number(first(r,'frame.cap_len')) or 0)<(number(first(r,'frame.len')) or 0) for r in rows),
                        malformed_frames=sum('_ws.malformed' in r for r in rows),scope='selected_bssid')
        variants={}; observations=[]; env=[]; evidence=[]
        advanced = (getattr(self, "capture_context", None) or {}).get("capture_profile") == "advanced_passive"
        extensions = {}
        if advanced:
            advertisements = [row for row in rows if number(first(row, "wlan.fc.type_subtype")) in (5, 8)]
            extensions["advertisement_damage"] = {
                "truncated": sum((number(first(row, "frame.cap_len")) or 0) < (number(first(row, "frame.len")) or 0)
                                 for row in advertisements),
                "malformed": sum("_ws.malformed" in row for row in advertisements),
            }
        for r in rows:
            subtype=number(first(r,'wlan.fc.type_subtype'))
            ref={'source_id':'capture-1','frame_number':number(first(r,'frame.number')),'time_epoch':float(first(r,'frame.time_epoch'))}
            if subtype in (5,8):
                security=extract(r,self.metadata["unsupported_fields"]); caps=capabilities(r)
                security['ssid']=feature(decode_ssid(first(r,'wlan.ssid')),['wlan.ssid'])
                security['advertised_channel']=feature(number(first(r,'wlan.ds.current_channel')),['wlan.ds.current_channel'])
                key=json.dumps([security,caps],sort_keys=True)
                v=variants.setdefault(key,{'id':'advertisement-'+str(len(variants)+1),'features':security,'wireless_capabilities':caps,
                                          'count':0,'first_epoch':ref['time_epoch'],'last_epoch':ref['time_epoch'],'frame_numbers':[]})
                v['count']+=1; v['first_epoch']=min(v['first_epoch'],ref['time_epoch']); v['last_epoch']=max(v['last_epoch'],ref['time_epoch'])
                v['frame_numbers'].append(ref['frame_number'])
            event = None
            if advanced:
                event = management_event(r, subtype, ref, target, self.metadata["unsupported_fields"])
            elif subtype in (0,1,2,3,11):
                event = {'subtype':subtype,'reference':ref,'features':extract(r,self.metadata['unsupported_fields']),
                    'metadata':{f:first(r,f) for f in ['wlan.fixed.auth.alg','wlan.fixed.auth_seq','wlan.fixed.status_code','wlan.fixed.aid','wlan.fc.protected','wlan.fc.retry']}}
            if event is not None:
                observations.append(event)
                evidence.append({'id':f'observation-{subtype}-{ref["frame_number"]}',
                    'source_id':'capture-1','frame_ranges':[[ref['frame_number'],ref['frame_number']]],
                    'first_epoch':ref['time_epoch'],'last_epoch':ref['time_epoch']})
            freq=number(first(r,'wlan_radio.frequency') or first(r,'radiotap.channel.freq'))
            signal=number(first(r,'radiotap.dbm_antsignal'))
            if freq is not None or signal is not None: env.append((freq,signal,ref['frame_number']))
        for v in variants.values():
            eid=v['id']; nums=v.pop('frame_numbers')
            # Exact frame ranges preserve all references compactly, including non-contiguous ranges.
            ranges=[]
            for n in sorted(set(nums)):
                if ranges and n==ranges[-1][1]+1: ranges[-1][1]=n
                else: ranges.append([n,n])
            evidence.append({'id':eid,'source_id':'capture-1','frame_ranges':ranges,'first_epoch':v['first_epoch'],'last_epoch':v['last_epoch']})
            for f in list(v['features'].values())+list(v['wireless_capabilities'].values()): f['evidence_refs']=[eid]
        conflict=[]
        for section in ('features','wireless_capabilities'):
            for name in next(iter(variants.values()))[section]:
                known={json.dumps(v[section][name]['value'],sort_keys=True) for v in variants.values() if v[section][name]['status']=='known'}
                if len(known)>1: conflict.append({'field':section+'.'+name,'variant_refs':[v['id'] for v in variants.values()]})
        signals=[s for _,s,_ in env if s is not None]
        missing=[{'field':name,'reason':'not observed or unsupported'} for name in next(iter(variants.values()))['features'] if all(v['features'][name]['status']=='unknown' for v in variants.values())]
        for item in missing:
            reasons = {v["features"][item["field"]].get("reason") for v in variants.values()}
            if len(reasons) == 1 and None not in reasons:
                item["reason"] = reasons.pop()
        if advanced:
            missing.extend([
                {"field": "negotiated_security", "reason": "insufficient_exchange_evidence"},
                *([{"field": "connection_events", "reason": "not_observed"}] if not observations else []),
            ])
        missing.extend({'field':f,'reason':'not obtainable from passive advertisements'} for f in ['password_strength','firmware','router_admin_state','wps_pin_enabled'])
        return {'schema_version':'1.0.0','assessment_id':'assessment_'+uuid4().hex,'created_at':datetime.now(timezone.utc).isoformat(),
                'assessment_mode':self.mode,'target_network':ap,'capture_metadata':metadata,
                'data_sources':[{'id':'capture-1','kind':'synthetic' if self.mode=='mock' else 'pcap','sha256':self.metadata['sha256']}],
                'advertised_security':list(variants.values()),
                'observed_connection_security':{'status':'known' if observations else 'unknown','events':observations,
                    'negotiated_security':feature(status='unknown')},
                'wireless_capabilities':{'variant_refs':[v['id'] for v in variants.values()]},
                'radio_environment':{'frequency_mhz':sorted({f for f,_,_ in env if f is not None}),
                    'rssi_dbm':{'min':min(signals) if signals else None,'max':max(signals) if signals else None,'samples':len(signals)},
                    'source_id':'capture-1','frame_numbers':[n for _,_,n in env]},
                'frame_statistics':{'target_bssid':statistics(rows),'scope_note':'Only selected BSSID; control frames without BSSID excluded'},
                'evidence_references':evidence,'missing_information':missing,'conflicting_evidence':conflict,
                'capture_limitations':list(CAPTURE_LIMITATIONS),
                'privacy':{'anonymized':False,'scope':'selected_bssid','raw_payload_included':False},'extensions':extensions}

def anonymize(data):
    """Sharing projection: remove identifiers, SSID octets, absolute times and capture fingerprint."""
    result=deepcopy(data)
    result['target_network']['bssid']='02:00:00:00:00:01'
    safe_ssid={'status':'redacted','value':'Target AP','hex':None}
    result['target_network']['ssid']=safe_ssid.copy()
    collection = result.get('extensions', {}).get('collection')
    if collection:
        collection['target_bssid'] = '02:00:00:00:00:01'
    if connected := result.get('extensions', {}).get('connected_assessment'):
        connected.pop('local', None)
    result.get('extensions', {}).pop('passive_failure', None)
    for v in result['advertised_security']:
        v['features']['ssid']['value']=safe_ssid.copy()
    origin=result['capture_metadata']['start_epoch']
    def scrub(value):
        if isinstance(value,dict):
            for key,item in list(value.items()):
                if key=='sha256': value[key]=None
                elif key in ('start_epoch','end_epoch','first_epoch','last_epoch','time_epoch') and item is not None:
                    value[key]=round(item-origin,9)
                else: scrub(item)
        elif isinstance(value,list):
            for item in value: scrub(item)
    scrub(result)
    if result['assessment_mode'] != 'connected_only':
        result['capture_metadata']['time_basis']='seconds_relative_to_first_target_frame'
    result['privacy']['anonymized']=True
    result['capture_limitations'].append(SHARING_LIMITATION)
    return result

def validate(data):
    import jsonschema
    schema=json.loads((Path(__file__).resolve().parent.parent/'contracts/ai_input.schema.json').read_text(encoding='utf8'))
    jsonschema.Draft202012Validator(schema).validate(data)

def export(data,folder):
    validate(data)
    folder=Path(folder)/data['assessment_id']
    folder.mkdir(parents=True,exist_ok=False)
    for name,value in [('capture_metadata',data['capture_metadata']),('frame_statistics',data['frame_statistics']),
                       ('security_features',data['advertised_security']),('ai_input',data)]:
        (folder/(name+'.json')).write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf8')
    return folder
