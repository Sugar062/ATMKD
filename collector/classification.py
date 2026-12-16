from collections import Counter
from .normalization import number, boolean

NAMES = {0:'Association Request',1:'Association Response',2:'Reassociation Request',3:'Reassociation Response',
         4:'Probe Request',5:'Probe Response',8:'Beacon',10:'Disassociation',11:'Authentication',12:'Deauthentication',13:'Action',
         27:'RTS',28:'CTS',29:'ACK',32:'Data',36:'Null Data',40:'QoS Data',44:'QoS Null'}
def first(row, key):
    values = row.get(key, [])
    return values[0] if values else None

def statistics(rows):
    sub = Counter(number(first(r,'wlan.fc.type_subtype')) for r in rows)
    types = Counter(number(first(r,'wlan.fc.type')) for r in rows)
    return {'total_frames':len(rows), 'ieee80211_frames':sum(v for k,v in sub.items() if k is not None),
            'frame_types':{name:types.get(n,0) for n,name in enumerate(['Management','Control','Data','Extension'])},
            'subtypes':{NAMES.get(k,str(k)):v for k,v in sub.items() if k is not None},
            'protected_frames':sum(boolean(first(r,'wlan.fc.protected')) is True for r in rows),
            'retry_frames':sum(boolean(first(r,'wlan.fc.retry')) is True for r in rows)}
