"""Reproduce and package the recorded SQL injection baseline, without rescanning."""
import argparse
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.sqli_benchmark import PIN, LABEL_BLOB, SEED, select_cohort
from app.sqli_audit import ARTIFACT_SHA256, POLICY_SHA256, validate_recorded, read_bound
from app.source_evidence import GitEvidence
from probe_sqli import IMAGE, SOURCE


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    source = GitEvidence(args.checkout, PIN)
    if source._git('rev-parse', PIN + ':expectedresults-1.2.csv').decode().strip() != LABEL_BLOB:
        raise ValueError('Unexpected label revision')
    labels = select_cohort(source._git('cat-file', 'blob', LABEL_BLOB))
    hashes = {n: source.lookup(SOURCE + n, 1, 1)['sha256'] for n in labels}
    contract = dict(commit=PIN, label_blob=LABEL_BLOB, seed=SEED, image=IMAGE,
                    policy_sha256=POLICY_SHA256, files=100)
    report = validate_recorded(args.baseline, contract, labels, hashes)
    with zipfile.ZipFile(args.output, 'x', compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr('audit.json', json.dumps(report, indent=2))
        for name, limit, checksum in (
                ('manifest.json', 1024*1024, None), ('summary.json', 1024*1024, None),
                ('semgrep.json', 32*1024*1024, ARTIFACT_SHA256), ('policy.yml', 1024*1024, POLICY_SHA256),
                ('semgrep.exitcode', 16, None)):
            bundle.writestr(name, read_bound(args.baseline/name, limit, checksum))
        for name, checksum in hashes.items():
            bundle.writestr('source/'+name, read_bound(args.baseline/'source'/name, 256*1024, checksum))
    print(json.dumps({k:v for k,v in report.items() if k not in ('files','outcomes')} |
                     {'output': str(args.output), 'fresh_scanner_runs': 0}, indent=2))


if __name__ == '__main__':
    main()
