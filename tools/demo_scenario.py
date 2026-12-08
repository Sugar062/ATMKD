"""Open an explicitly synthetic scenario in an isolated demo database; no scanning/API."""
import argparse
import dataclasses
import json
import sys
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'src'))
from secure_wave.domain.models import AccessPoint
from secure_wave.normalization.evidence import snapshot_for
from config.settings import settings
import gui.main_window as main_window


def main():
    data=json.loads((ROOT/'tests/fixtures/assessment_scenarios.synthetic.json').read_text(encoding='utf-8'))['scenarios']
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('scenario',choices=list(data));args=parser.parse_args()
    item=data[args.scenario]
    with patch.object(main_window,'settings',dataclasses.replace(settings,db_path=ROOT/'.local/demo-v2/demo.db')):
        window=main_window.MainWindow();window.title('SYNTHETIC DEMO - '+args.scenario)
        window.snapshot=snapshot_for(AccessPoint('SYNTHETIC '+args.scenario,'02:00:00:00:00:01','synthetic','Synthetic educational fixture',security=item['security']),item['mode'])
        window.snapshot['synthetic']=True
        window.show_page('Security Assessment')
        window._pages['Security Assessment'].include_ai.set(False)
        window.mainloop()


if __name__=='__main__':main()
