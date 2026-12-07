"""Resolve unresolved digest candidates using freshly generated configuration evidence.

Trusted local caller authorizes the commit and exact Java/resource paths.
No target execution, hosted requests, or automatic security verdicts.
"""
from collections import Counter, defaultdict
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

MAX_RESOURCES = 16
MAX_ARTIFACT = 1024 * 1024


def _path(value):
    if (not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_./$-]{1,512}', value)
            or any(p in ('', '.', '..') for p in value.split('/'))):
        raise ValueError('Invalid authorized path')
    return value


def _match_rows(candidates, raw):
    """Bind only unique unresolved candidate locations to unique analyzer rows."""
    locations = Counter((r['path'], r['line']) for r in candidates)
    by_location = defaultdict(list)
    for index, row in enumerate(raw.decode('utf-8').splitlines()):
        fields = row.split('\t')
        if len(fields) != 8 or not re.fullmatch(r'[1-9][0-9]{0,8}', fields[1]):
            raise ValueError('Invalid analyzer row')
        by_location[_path(fields[0]), int(fields[1])].append(index)
    return {key: indices[0] for key, indices in by_location.items()
            if len(indices) == 1 and locations[key] == 1}


def _analyze(root, resource_root, expected_files):
    helper = Path(__file__).with_name('java') / 'ConfigDigest.java'
    run = subprocess.run(['java', '-Xmx192m', str(helper), str(root), resource_root],
                         capture_output=True, timeout=90, check=False)
    summary = re.fullmatch(rb'parsed_java_files=(\d+) diagnostics=(\d+) config_observations=(\d+)\s*', run.stderr)
    if (run.returncode != 0 or not summary or int(summary[1]) != expected_files or int(summary[2]) != 0
            or len(run.stdout) > MAX_ARTIFACT or int(summary[3]) != len(run.stdout.splitlines())):
        raise ValueError('Configuration analyzer incomplete')
    return run.stdout


def resolve_revision(checkout, commit, paths, resource_root, resources):
    from .git_discovery import discover_revision
    from .source_evidence import GitEvidence, MAX_BYTES, MAX_LINES
    from .config_investigation import ConfigScope, investigate_binding
    from .config_claims import verify_config_claim
    from .java_flow_claims import compiled_verifier, verify_java_flow

    root_name = _path(resource_root)
    if (not isinstance(resources, (list, tuple)) or not 1 <= len(resources) <= MAX_RESOURCES
            or any(not _path(p).startswith(root_name + '/') or not p.endswith('.properties') for p in resources)
            or len(set(resources)) != len(resources)):
        raise ValueError('Invalid authorized resource scope')
    for path in paths:
        _path(path)
    discovery = discover_revision(checkout, commit, paths)
    targets = [dict(path=r['path'], line=r['line'], discovery_citation_id=r['citation_id'],
                    status='unresolved', reason='binding_not_established')
               for r in discovery['candidates'] if r['status'] == 'unresolved']
    result = dict(commit=commit, mode='deterministic_configuration_followup', review_required=True,
                  model_attempts=0, fresh_analyzer_runs=0, analyzer_status='not_needed',
                  discovery=discovery, investigations=targets)
    selected = sorted({r['path'] for r in targets if r['discovery_citation_id']})
    if selected:
        source = GitEvidence(checkout, commit)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'snapshot'
            root.mkdir()
            ranges = {}
            try:
                for path in selected + sorted(resources):
                    first = source.lookup(path, 1, 1)
                    raw = source._git('cat-file', 'blob', first['blob'])
                    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != first['sha256']:
                        raise ValueError('Snapshot digest mismatch')
                    if path in resources:
                        lines = raw.decode('utf-8').split('\n')
                        if lines[-1] == '':
                            lines.pop()
                        if not 1 <= len(lines) <= MAX_LINES:
                            raise ValueError('Resource exceeds citation range')
                        ranges[path] = (1, len(lines))
                    target = root / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(raw)
                result['fresh_analyzer_runs'] = 1
                raw = _analyze(root, root_name, len(selected))
                matches = _match_rows(discovery['candidates'], raw)
                result['analyzer_status'] = 'completed'
                result['artifact_sha256'] = hashlib.sha256(raw).hexdigest()
                result['analyzer_rows'] = len(raw.splitlines())
                artifact = Path(tmp) / 'bindings.tsv'
                artifact.write_bytes(raw)
                scope = ConfigScope(commit, result['artifact_sha256'], frozenset(selected), ranges)
                with compiled_verifier() as command:
                    for row in targets:
                        index = matches.get((row['path'], row['line']))
                        if index is None or not row['discovery_citation_id']:
                            continue
                        try:
                            investigation = investigate_binding(checkout, scope, artifact, index)
                            resource = verify_config_claim(checkout, investigation)
                            flow = verify_java_flow(checkout, investigation, root_name, command)
                            row.update(binding=investigation['binding'], evidence=investigation['evidence'],
                                       resource_claim=resource, flow_claim=flow)
                            states = {resource['status'], flow['status']}
                            if 'contradicted' in states:
                                row.update(status='claim_contradicted', reason='independent_verifier_disagrees')
                            elif states == {'supported'}:
                                row.update(status='configuration_claims_supported', reason='local_witness_only')
                            else:
                                row['reason'] = 'independent_verification_incomplete'
                        except (ValueError, OSError):
                            row['reason'] = 'binding_rejected'
            except (ValueError, OSError, subprocess.SubprocessError):
                result['analyzer_status'] = 'incomplete'
    result['resolution_counts'] = dict(Counter(r['status'] for r in targets))
    return result
