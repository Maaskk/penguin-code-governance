"""Run bounded discovery on an explicitly authorized immutable Git scope.

The trusted caller authorizes repository, checkout, revision and full paths.
Neither a model nor the working tree determines which files are read.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import tempfile

from .discovery_agent import run_discovery, MAX_FILES, MAX_BYTES
from .source_evidence import GitEvidence, EvidenceError


def discover_revision(checkout, commit, paths, **policy):
    if (not isinstance(paths, (list, tuple)) or not 1 <= len(paths) <= MAX_FILES or
            any(not isinstance(p, str) or not p.endswith('.java') for p in paths) or
            len(set(paths)) != len(paths)):
        raise ValueError('Invalid authorized Java scope')
    source = GitEvidence(checkout, commit)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        aliases, manifest = {}, []
        for index, path in enumerate(sorted(paths)):
            # lookup validates the path, tracked blob type and source size.
            first = source.lookup(path, 1, 1)
            raw = source._git('cat-file', 'blob', first['blob'])
            if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != first['sha256']:
                raise EvidenceError('Snapshot digest mismatch')
            # Unique staging names are safe for parse-only Java, not compilation.
            alias = f'Source{index:03d}.java'
            aliases[alias] = path
            (root / alias).write_bytes(raw)
            manifest.append({'file': alias, 'sha256': first['sha256']})
        result = run_discovery(root, manifest, **policy)
    scope = [{'path': aliases[r['file']], 'sha256': r['sha256']} for r in manifest]
    refs = {}
    verified = {}
    for item in result['citations']:
        path = aliases[item['file']]
        try:
            citation = source.lookup(path, item['start'], item['end'])
            if (citation['sha256'] != item['sha256'] or citation['text'] != item['text'] or
                    not source.verify(citation)):
                raise EvidenceError('Citation mismatch')
        except EvidenceError:
            continue
        refs[item['id']] = citation['id']
        verified[citation['id']] = citation
    for row in result['candidates']:
        row['path'] = aliases[row.pop('file')]
        if row['evidence_status'] == 'source_bound':
            ref = refs.get(row['citation_id'])
            row.update(citation_id=ref, evidence_status='git_bound' if ref else 'unavailable')
    result['citations'] = list(verified.values())
    result['evidence_counts'] = dict(Counter(r['evidence_status'] for r in result['candidates']))
    result['commit'] = commit
    result['scope'] = scope
    result['scope_sha256'] = hashlib.sha256(json.dumps({'commit': commit, 'sources': scope}, sort_keys=True).encode()).hexdigest()
    result['coverage'] = 'explicit_java_scope_only'
    return result
