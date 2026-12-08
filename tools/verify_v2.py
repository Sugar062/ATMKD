"""Offline GUI/report verification and optional own-window screenshots using fixtures."""
from __future__ import annotations
import argparse
import dataclasses
import json
import sys
import time
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'src'))
import tkinter as tk
from config.settings import settings
from secure_wave.domain.models import AccessPoint
from secure_wave.normalization.evidence import snapshot_for
from core.edition_reports import export_report
import gui.main_window as main_window


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--capture-ui',action='store_true');args=parser.parse_args()
    out=ROOT/'.local/upgrade-v2';out.mkdir(parents=True,exist_ok=True)
    original=tk.Tk.__init__
    def init(self,*a,**kw):
        original(self,*a,**kw)
        if not args.capture_ui:self.withdraw()
    data=json.loads((ROOT/'tests/fixtures/assessment_scenarios.synthetic.json').read_text(encoding='utf-8'))['scenarios']
    receipts=[]
    with patch.object(tk.Tk,'__init__',init),patch.object(main_window,'settings',dataclasses.replace(settings,db_path=out/'final_gui.db')),patch('subprocess.run',side_effect=AssertionError('Offline verification must not scan or probe')):
        window=main_window.MainWindow();window.geometry('1240x820+25+25');window.title('SYNTHETIC TEST DATA - Secure Wave Analyzer V2')
        try:
            for name,item in data.items():
                s=snapshot_for(AccessPoint('SYNTHETIC '+name,'02:00:00:00:00:01','fixture','Synthetic fixture',security=item['security']),item['mode']);s['synthetic']=True
                window.snapshot=s;window.result=window.service.assess(s)
                if name=='wpa2-pmf-improvement':
                    bundle=window.service.repository.assessment(window.result['assessment_id'])
                    for suffix in ('.pdf','.csv','.json'):export_report(bundle,str(out/('synthetic-v2-report'+suffix)))
                receipts.append({'scenario':name,'status':window.result['assessment_status'],'risk':window.result['configuration_risk'],'completeness':window.result['completeness']})
            pages=[]
            for name in main_window.NAV_ITEMS:window.show_page(name);window.update();pages.append(name)
            # Display an informative no-risk-but-improvement case, not a fabricated live network.
            item=data['wpa2-pmf-improvement'];window.snapshot=snapshot_for(AccessPoint('SYNTHETIC Demo Wi-Fi','02:00:00:00:00:01','fixture','Synthetic fixture',security={**item['security'],'wps_advertised':True}));window.snapshot['synthetic']=True;window.result=window.service.assess(window.snapshot)
            if args.capture_ui:
                from tools.ui_capture import capture_window
                for page,name in [('Security Assessment','after-overview'),('Settings','after-settings'),('Assessment History','after-history')]:
                    window.show_page(page);window.update();capture_window(window,out/(name+'.png'))
                window.show_page('Security Assessment');window._pages['Security Assessment'].tabs.select(1);window.update();capture_window(window,out/'after-technical.png')
            # Basic responsive layout at supported minimum and normal sizes.
            for size in ('1000x640','1240x820'):
                window.geometry(size);window.update_idletasks();window.update()
                assert window.winfo_width()>=1000
            result={'pages':pages,'page_count':len(pages),'scenarios':receipts,'database':'isolated .local/upgrade-v2/final_gui.db','network_calls':False,'real_api_calls':False,'screenshots':'own-process PrintWindow; synthetic data only' if args.capture_ui else 'not requested','limits':'Not a full UAT or multi-monitor/DPI certification.'}
            (out/'gui-verification.json').write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result,indent=2))
        finally:window.destroy()


if __name__=='__main__':main()
