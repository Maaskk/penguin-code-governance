"""Inventory bounded collection origin candidates in a public source snapshot."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.collection_evidence import inventory

if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    manifest=json.loads((args.folder/'manifest.json').read_text())['files']
    scope=[{k:r[k] for k in ('file','sha256')} for r in manifest]
    rows=inventory(args.folder/'source',scope)
    result=dict(mode='local_collection_origin_inventory',files=len(scope),counts=dict(Counter(r['kind'] for r in rows)),files_with_candidates=len({r['file'] for r in rows}),model_attempts=0,review_required=True,rows=rows)
    with args.output.open('x') as out:
        json.dump(result,out,indent=2)
    print(json.dumps({k:v for k,v in result.items() if k!='rows'},indent=2))
