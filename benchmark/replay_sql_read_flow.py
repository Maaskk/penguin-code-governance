"""Trace local collection-read dependencies to candidate SQL arguments."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.sql_read_flow import trace

if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    manifest=json.loads((args.folder/'manifest.json').read_text())['files']
    scope=[{k:r[k] for k in ('file','sha256')} for r in manifest]
    links=trace(args.folder/'source',scope)
    result=dict(mode='local_read_to_sql_dependency',files=len(scope),links=len(links),files_with_links=len({r['file'] for r in links}),origins=dict(Counter(r['origin'] for r in links)),model_attempts=0,review_required=True,rows=links)
    with args.output.open('x') as out:
        json.dump(result,out,indent=2)
    print(json.dumps({k:v for k,v in result.items() if k!='rows'},indent=2))
