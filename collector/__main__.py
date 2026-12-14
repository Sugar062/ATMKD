import argparse
from .reader import PcapReader
from .pipeline import Assessment, anonymize, export

def main():
    p=argparse.ArgumentParser(description='Offline Wi-Fi Evidence Collector')
    p.add_argument('capture'); p.add_argument('--bssid',required=True)
    p.add_argument('--authorized',action='store_true',help='Confirm permission to assess selected BSSID')
    p.add_argument('--output',default='output'); p.add_argument('--local-identifiers',action='store_true')
    a=p.parse_args()
    if not a.authorized: p.error('--authorized is required')
    try:
        r=PcapReader(); assessment=Assessment(r.read(a.capture),a.capture,r)
        data=assessment.build(a.bssid)
        if not a.local_identifiers: data=anonymize(data)
        print(export(data,a.output)/'ai_input.json')
    except Exception as e: p.exit(1,str(e)+'\n')

if __name__=='__main__': main()
