from .classification import first
from .normalization import number, boolean

FIELDS = {'privacy':'wlan.fixed.capabilities.privacy','rsn_version':'wlan.rsn.version',
          'wpa_version':'wlan.wfa.ie.wpa.version','pmf_capable':'wlan.rsn.capabilities.mfpc',
          'pmf_required':'wlan.rsn.capabilities.mfpr','beacon_interval_tu':'wlan.fixed.beacon',
          'wps_version':'wps.version','wps_state':'wps.wifi_protected_setup_state',
          'wps_config_methods':'wps.config_methods','wps_selected_registrar':'wps.selected_registrar',
          'wps_device_password_id':'wps.device_password_id','wps_ap_setup_locked':'wps.ap_setup_locked',
          'wps_version2':'wps.ext.version2','wps_selected_registrar_config_methods':'wps.selected_registrar_config_methods',
          'wps_rf_bands':'wps.rf_bands','rsn_capabilities':'wlan.rsn.capabilities',
          'rsn_extension':'wlan.rsnx','sae_hash_to_element':'wlan.rsnx.sae_hash_to_element','sae_pk':'wlan.rsnx.sae_pk'}
CIPHER = {0:'Use group cipher',1:'WEP40',2:'TKIP',4:'CCMP-128',5:'WEP104',6:'BIP-CMAC-128',8:'GCMP-128',9:'GCMP-256',10:'CCMP-256',11:'BIP-GMAC-128',12:'BIP-GMAC-256',13:'BIP-CMAC-256'}
AKM = {1:'802.1X',2:'PSK',3:'FT-802.1X',4:'FT-PSK',5:'802.1X-SHA256',6:'PSK-SHA256',8:'SAE',9:'FT-SAE',11:'Suite-B',12:'Suite-B-192',18:'OWE',24:'SAE-extended',25:'FT-SAE-extended'}

def feature(value=None, fields=(), status=None):
    return {'status':status or ('known' if value is not None else 'unknown'), 'value':value, 'fields':list(fields)}

def suites(row,prefix,akm=False):
    types,ouis = row.get(prefix+'.type',[]),row.get(prefix+'.oui',[])
    if not types: return feature(fields=[prefix+'.oui',prefix+'.type'])
    values=[]
    for i,t in enumerate(types):
        raw_oui = ouis[i] if i < len(ouis) else None
        if isinstance(raw_oui, str) and ':' in raw_oui:
            raw_oui = '0x' + raw_oui.replace(':', '')
        oui = number(raw_oui)
        n=number(t)
        standard=0x0050f2 if '.wpa.' in prefix else 0x000fac
        values.append({'oui':oui,'type':n,'name':(AKM if akm else CIPHER).get(n,'unknown') if oui==standard else 'unknown'})
    values = sorted({(v['oui'],v['type'],v['name']) for v in values}, key=str)
    return feature([dict(zip(('oui','type','name'),v)) for v in values],[prefix+'.oui',prefix+'.type'])

def extract(row, unsupported=()):
    result={}
    for name,field in FIELDS.items():
        v=number(first(row,field))
        if name in ('privacy','pmf_capable','pmf_required','wps_selected_registrar','wps_ap_setup_locked','sae_hash_to_element','sae_pk'):
            v=boolean(first(row,field))
        result[name]=feature(v,[field])
    for name,prefix in [('group_cipher','wlan.rsn.gcs'),('pairwise_ciphers','wlan.rsn.pcs'),('akm_suites','wlan.rsn.akms'),('group_management_cipher','wlan.rsn.gmcs'),('wpa_group_cipher','wlan.wfa.ie.wpa.mcs'),('wpa_pairwise_ciphers','wlan.wfa.ie.wpa.ucs'),('wpa_akm_suites','wlan.wfa.ie.wpa.akms')]:
        result[name]=suites(row,prefix,'akm' in name)
    # Presence is evidence. Absence alone does not prove WPS is disabled.
    result['wps_advertisement']=feature(True if any(k.startswith('wps.') and v for k,v in row.items()) else None,['wps.version','wps.wifi_protected_setup_state'])
    protocols=[]
    if result['rsn_version']['value'] is not None: protocols.append('RSN')
    if result['wpa_version']['value'] is not None: protocols.append('WPA')
    result['security_protocol']=feature(protocols or None,['wlan.rsn.version','wlan.wfa.ie.wpa.version'])
    captured, original = (number(first(row, key)) for key in ("frame.cap_len", "frame.len"))
    damaged = "_ws.malformed" in row or (captured is not None and original is not None and captured < original)
    for item in result.values():
        if item["status"] == "unknown":
            fields = item["fields"]
            if damaged or any(first(row, field) is not None for field in fields):
                item["reason"] = "malformed"
            elif any(field in unsupported for field in fields):
                item["reason"] = "unsupported"
            else:
                item["reason"] = "not_observed"
    return result

def capabilities(row):
    result = {n:feature(first(row,f),[f]) for n,f in [('ht','wlan.ht.capabilities'),('vht','wlan.vht.capabilities'),('he_mac','wlan.ext_tag.he_mac_caps')]}
    phy_fields=['wlan.ext_tag.he_phy_cap.'+s for s in ['fbytes','bits_8_to_23','bits_24_to_39','bits_40_to_55','bits_56_to_71','bits_72_to_87']]
    phy={f:row[f] for f in phy_fields if f in row}
    result['he_phy']=feature(phy or None,phy_fields)
    result['he_advertised']=feature(True if 35 in [number(v) for v in row.get('wlan.ext_tag.number',[])] else None,['wlan.ext_tag.number'])
    return result
