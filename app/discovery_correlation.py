"""Review-only A2 links over trusted scanner and fresh configuration outputs.

A shared path/line is a candidate relationship, never a deduplication verdict.
The producers must authenticate scope and verify source evidence before use.
"""
from collections import Counter, defaultdict
from copy import deepcopy
import re

RULES = {('semgrep', 'weak-java-digest'), ('pmd', 'WeakDigestLiteral')}


def _require(ok):
    if not ok:
        raise ValueError('Invalid correlation input')


def _hex(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def _location(path, line):
    _require(isinstance(path, str) and path and len(path) <= 1024 and
             all(ord(c) >= 32 and ord(c) != 127 for c in path) and '\\' not in path and
             not set(path.split('/')) & {'', '.', '..'} and type(line) is int and line > 0)
    return path, line


def _citation(c, commit, path, line):
    return (isinstance(c, dict) and _hex(c.get('id')) and c.get('commit') == commit and
            c.get('path') == path and type(c.get('start')) is int and
            type(c.get('end')) is int and c['start'] <= line <= c['end'])


def associate(scan, followup):
    commit = scan['commit']
    discovery = followup['discovery']
    _require(isinstance(commit, str) and re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', commit) and
             commit == followup['commit'] == discovery['commit'])
    _require(scan['mode'] in ('archived_scanner_replay', 'live_scanner_receipt_replay') and
             scan['fresh_scanner_runs'] == 0 and followup['mode'] == 'deterministic_configuration_followup' and
             discovery['coverage'] == 'explicit_java_scope_only' and discovery['discovered'] is True and
             followup['review_required'] is True and followup['model_attempts'] == 0)
    if scan['mode'] == 'live_scanner_receipt_replay':
        _require(scan.get('receipt_status') == 'validated')
    scope = {r['path']: r['sha256'] for r in discovery['scope']}
    _require(1 <= len(scope) <= 100 and len(scope) == len(discovery['scope']) and all(_hex(h) for h in scope.values()))
    refs = {c['id']: c for c in discovery['citations']}
    _require(len(refs) == len(discovery['citations']))
    rows = scan['results']
    candidates = discovery['candidates']
    targets = followup['investigations']
    _require(len(rows) <= 1000 and len(candidates) <= 2048 and len(targets) <= 2048 and
             scan['observations'] == len(rows) and scan['evidence_ready'] == sum(r['status'] == 'evidence_ready' for r in rows))
    by_scan, by_candidate, by_target = defaultdict(list), defaultdict(list), defaultdict(list)
    identities = set()
    for i, row in enumerate(rows):
        loc = _location(row['source_path'], row['line'])
        _require(loc[0] in scope and (row['tool'], row['rule'].rsplit('.', 1)[-1]) in RULES and
                 type(row['location_index']) is int and row['location_index'] >= 0 and
                 isinstance(row['source_ref'], str) and re.fullmatch(r'[0-9a-f]{64}#/runs/[0-9]+/results/[0-9]+', row['source_ref']))
        identity = (row['tool'], row['source_ref'], row['location_index'])
        _require(identity not in identities)
        identities.add(identity)
        _require(row['status'] in ('evidence_ready', 'needs_review'))
        if row['status'] == 'evidence_ready':
            _require(_hex(row['citation_id']))
        by_scan[loc].append(i)
    for i, row in enumerate(candidates):
        loc = _location(row['path'], row['line'])
        _require(loc[0] in scope and row['status'] in ('weak_literal', 'unresolved') and
                 row['evidence_status'] in ('git_bound', 'unavailable', 'not_collected'))
        if row['evidence_status'] == 'git_bound':
            c = refs.get(row['citation_id'])
            _require(_citation(c, commit, *loc) and c.get('sha256') == scope[loc[0]])
        else:
            _require(row['citation_id'] is None)
        by_candidate[loc].append(i)
    for i, row in enumerate(targets):
        loc = _location(row['path'], row['line'])
        _require(row['status'] in ('configuration_claims_supported', 'claim_contradicted', 'unresolved') and
                 any(candidates[j]['status'] == 'unresolved' and candidates[j]['citation_id'] == row['discovery_citation_id'] for j in by_candidate[loc]))
        if row['status'] == 'configuration_claims_supported':
            binding = row['binding']
            _require(followup['analyzer_status'] == 'completed' and followup['fresh_analyzer_runs'] == 1 and
                     row['discovery_citation_id'] is not None and binding['source'] == loc[0] and binding['sink_line'] == loc[1] and
                     _hex(followup['artifact_sha256']) and binding['artifact_sha256'] == followup['artifact_sha256'] and
                     binding['analyzer_classification'] in ('weak_digest_candidate', 'outside_weak_list'))
            evidence = row['evidence']
            _require(all(c['commit'] == commit and _hex(c['id']) for c in evidence.values()) and
                     any(_citation(c, commit, *loc) and c.get('sha256') == scope[loc[0]] for c in evidence.values()))
            ids = {c['id'] for c in evidence.values()}
            config = evidence.get('configuration')
            _require(isinstance(config, dict) and config['path'] == binding['resource'] and
                     config['sha256'] == binding['resource_sha256'] and _hex(config['sha256']))
            for key in ('resource_claim', 'flow_claim'):
                claim = row[key]
                _require(claim['status'] == 'supported' and claim['citation_ids'] and set(claim['citation_ids']) <= ids)
            _require(row['resource_claim']['resource_classification'] == binding['analyzer_classification'] and
                     config['id'] in row['resource_claim']['citation_ids'] and config['id'] in row['flow_claim']['citation_ids'] and
                     any(_citation(c, commit, *loc) and c['id'] in row['flow_claim']['citation_ids'] for c in evidence.values()))
        by_target[loc].append(i)
    _require(Counter((r['path'], r['line'], r['discovery_citation_id']) for r in targets) ==
             Counter((r['path'], r['line'], r['citation_id']) for r in candidates if r['status'] == 'unresolved'))
    links = []
    for loc in sorted(set(by_scan) | set(by_candidate)):
        si, ci, ti = by_scan[loc], by_candidate[loc], by_target[loc]
        engines = [rows[i]['tool'] for i in si]
        if len(ci) > 1 or len(ti) > 1 or len(set(engines)) != len(engines):
            relation = 'ambiguous_location'
        elif not si:
            relation = 'no_recorded_scanner_observation'
        elif not ci:
            relation = 'scanner_only_location'
        elif (all(rows[i]['status'] == 'evidence_ready' for i in si) and candidates[ci[0]]['evidence_status'] == 'git_bound'):
            relation = 'candidate_shared_location'
        else:
            relation = 'evidence_incomplete'
        links.append(dict(path=loc[0], line=loc[1], relationship=relation, scanner_indices=si,
                          discovery_indices=ci, configuration_indices=ti, review_required=True))
    return dict(commit=commit, mode='deterministic_location_association', review_required=True,
                relationship_counts=dict(Counter(r['relationship'] for r in links)), links=links,
                scanner_observations=deepcopy(rows), discovery_candidates=deepcopy(candidates),
                configuration_investigations=deepcopy(targets))
