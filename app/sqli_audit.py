"""Paired forensic audit of the frozen SQL injection development baseline."""
from collections import Counter
import hashlib
import json
from pathlib import Path

from .sqli_benchmark import RULES, normalized_path, score_baseline

ARTIFACT_SHA256 = '664616cadb7ab9d4ce6248389e7b90d21686afa97e8630df27e10fa4f8c5fe7d'
POLICY_SHA256 = '80298f06e10d7e34c1c7a98f126059f5ccbd27096c8b63342c9a31f39601a129'


def read_bound(path, limit, expected=None):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected regular artifact')
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or (expected is not None and hashlib.sha256(raw).hexdigest() != expected):
        raise ValueError('Artifact digest or size mismatch')
    return raw


def paired_audit(doc, labels):
    """Use file-level outcomes; retain every alert's reported source range."""
    scores = score_baseline(doc, labels)
    records = {name: {'file': name, 'label': label, 'alerts': {r: [] for r in RULES}}
               for name, label in sorted(labels.items())}
    for alert in doc['results']:
        name = normalized_path(alert['path'])
        rule = alert['check_id'].rsplit('.', 1)[-1]
        start, end = alert['start']['line'], alert['end']['line']
        if type(start) is not int or type(end) is not int or not 1 <= start <= end:
            raise ValueError('Invalid scanner source range')
        records[name]['alerts'][rule].append({'start_line': start, 'end_line': end})
    groups = Counter()
    outcomes = {r: {'tp': [], 'fp': [], 'fn': [], 'tn': []} for r in RULES}
    union, intersection = [], []
    for name, row in records.items():
        flags = [bool(row['alerts'][r]) for r in RULES]
        label = row['label']
        row['outcomes'] = {}
        for rule, flag in zip(RULES, flags):
            outcome = ('tp' if flag else 'fn') if label else ('fp' if flag else 'tn')
            outcomes[rule][outcome].append(name)
            row['outcomes'][rule] = outcome
        pattern = 'both' if all(flags) else 'sink_only' if flags[0] else 'taint_only' if flags[1] else 'neither'
        row['agreement'] = pattern
        groups[('positive' if label else 'negative', pattern)] += 1
        if any(flags):
            union.append(name)
        if all(flags):
            intersection.append(name)
    def metrics(names):
        tp = sum(labels[n] for n in names)
        fp = len(names) - tp
        fn = sum(labels.values()) - tp
        tn = len(labels) - tp - fp - fn
        return dict(tp=tp, fp=fp, fn=fn, tn=tn, f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None)
    return dict(scores=scores, agreement={label: {p: groups[label, p] for p in ('both','sink_only','taint_only','neither')}
                                         for label in ('positive','negative')},
                union=metrics(union), intersection=metrics(intersection), outcomes=outcomes,
                files=list(records.values()), evaluation_unit='benchmark_file', model_requests=0)


def validate_recorded(folder, contract, labels, source_hashes):
    """Recheck the exact reported baseline and its authorized source manifest."""
    folder = Path(folder)
    manifest = json.loads(read_bound(folder/'manifest.json', 1024*1024))
    summary = json.loads(read_bound(folder/'summary.json', 1024*1024))
    if manifest['contract'] != contract or summary['contract'] != contract or summary['status'] != 'baseline_complete':
        raise ValueError('Recorded contract mismatch')
    if (summary['artifact_sha256'] != ARTIFACT_SHA256 or summary['exit_code'] != 0 or
            read_bound(folder/'semgrep.exitcode', 16).strip() != b'0'):
        raise ValueError('Recorded execution mismatch')
    if len(labels) != 100 or sum(labels.values()) != 50 or set(source_hashes) != set(labels):
        raise ValueError('Invalid authorized cohort')
    expected = [{'file': n, 'sha256': source_hashes[n], 'label': labels[n]} for n in sorted(labels)]
    if manifest['files'] != expected:
        raise ValueError('Manifest does not match pinned cohort')
    read_bound(folder/'policy.yml', 1024*1024, POLICY_SHA256)
    raw = read_bound(folder/'semgrep.json', 32*1024*1024, ARTIFACT_SHA256)
    report = paired_audit(json.loads(raw), labels)
    if report['scores'] != summary['scores']:
        raise ValueError('Reported scores do not reproduce')
    for row in report['files']:
        name = row['file']
        source = read_bound(folder/'source'/name, 256*1024, source_hashes[name])
        lines = len(source.decode('utf-8').splitlines())
        if any(a['end_line'] > lines for alerts in row['alerts'].values() for a in alerts):
            raise ValueError('Alert range outside source')
    return dict(report, contract=contract, artifact_sha256=ARTIFACT_SHA256)
