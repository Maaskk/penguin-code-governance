"""Frozen file-level SQL injection cohort and baseline scoring."""
import csv
import hashlib
import re

PIN = 'cf1a3e951c25e07dee587d5d6f5474f22f81928c'
LABEL_BLOB = 'f23eeced4626da5597a1e182942d43e874c3a53f'
SEED = 'appsec-sqli-baseline-v1'
RULES = ('sqli-sink-control', 'sqli-request-taint')


def select_cohort(raw, per_class=50):
    if type(per_class) is not int or not 1 <= per_class <= 50:
        raise ValueError('Invalid cohort size')
    groups = {True: [], False: []}
    seen = set()
    for row in csv.reader(raw.decode('utf-8').splitlines()):
        if not row or row[0].startswith('#'):
            continue
        if len(row) != 4 or not re.fullmatch(r'BenchmarkTest\d{5}', row[0]) or row[0] in seen:
            raise ValueError('Invalid benchmark label row')
        seen.add(row[0])
        if row[1] != 'sqli':
            continue
        if row[2] not in ('true', 'false') or row[3] != '89':
            raise ValueError('Invalid SQL injection label')
        groups[row[2] == 'true'].append(row[0] + '.java')
    if any(len(names) < per_class for names in groups.values()):
        raise ValueError('Insufficient cohort candidates')
    selected = {}
    for label, names in groups.items():
        order = sorted(names, key=lambda n: (hashlib.sha256((SEED + ':' + n).encode()).hexdigest(), n))
        selected.update({n: label for n in order[:per_class]})
    return dict(sorted(selected.items()))


def normalized_path(value):
    if not isinstance(value, str):
        raise ValueError('Invalid scanner path')
    for prefix in ('/src/', 'src/', './'):
        if value.startswith(prefix):
            value = value[len(prefix):]
            break
    if not re.fullmatch(r'BenchmarkTest\d{5}\.java', value):
        raise ValueError('Unexpected scanner path')
    return value


def score_baseline(doc, labels):
    if (not isinstance(doc.get('errors'), list) or doc['errors'] or doc.get('skipped_rules') or
            not isinstance(doc.get('results'), list) or not isinstance(doc.get('paths', {}).get('scanned'), list)):
        raise ValueError('Incomplete scanner output')
    scanned = [normalized_path(p) for p in doc['paths']['scanned']]
    if not labels or len(scanned) != len(set(scanned)) or set(scanned) != set(labels):
        raise ValueError('Scanner target coverage mismatch')
    hits = {rule: set() for rule in RULES}
    counts = dict.fromkeys(RULES, 0)
    for row in doc['results']:
        rule = row['check_id'].rsplit('.', 1)[-1]
        path = normalized_path(row['path'])
        if rule not in hits or path not in labels:
            raise ValueError('Unexpected scanner result')
        hits[rule].add(path)
        counts[rule] += 1
    result = {}
    for rule, predicted in hits.items():
        tp = sum(labels[n] for n in predicted)
        fp = len(predicted) - tp
        fn = sum(labels.values()) - tp
        tn = len(labels) - tp - fp - fn
        result[rule] = dict(raw_alerts=counts[rule], flagged_files=len(predicted), tp=tp, fp=fp, fn=fn, tn=tn,
                            precision=tp/(tp+fp) if tp+fp else None, recall=tp/(tp+fn) if tp+fn else None,
                            f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,
                            accuracy=(tp+tn)/len(labels))
    return result
