"""Persistent four-stage review control on the pinned public OWASP scope."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from replay_investigations import replay, ROOT, PIN, SOURCE, ARTIFACTS
from app.fresh_config import resolve_revision
from app.discovery_correlation import associate
from app.durable_workflow import advance, review_locations, STAGES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('database', type=Path)
    parser.add_argument('--one-stage', action='store_true')
    args = parser.parse_args()
    paths_file = ROOT / 'benchmark/planner/development-files.txt'
    paths = [SOURCE + name for name in paths_file.read_text().splitlines()]
    resources = ['src/main/resources/benchmark.properties']
    files = sorted([*(ROOT / 'app').rglob('*.py'), *(ROOT / 'app/java').glob('*.java'),
                    paths_file, Path(__file__).resolve(), ROOT / 'benchmark/replay_investigations.py',
                    *(ROOT / 'docs/research/r0' / f'head-{tool}.sarif' for tool in ARTIFACTS)])
    contract = dict(schema='public-workflow-v1', repository='OWASP-Benchmark/BenchmarkJava',
                    commit=PIN, checkout=str(args.checkout.resolve()), paths=paths, resources=resources,
                    mode='deterministic', runtime_hashes={str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files})
    executed = []
    def execute(stage, inputs):
        executed.append(stage)
        if stage == 'scan':
            return replay(args.checkout)
        if stage == 'investigate':
            return resolve_revision(args.checkout, PIN, paths, 'src/main/resources', resources)
        if stage == 'associate':
            return associate(inputs['scan'], inputs['investigate'])
        if stage == 'review':
            return review_locations(inputs['associate'])
        raise ValueError('Unsupported stage')
    for _ in range(1 if args.one_stage else len(STAGES)):
        state = advance(args.database, contract, execute)
        if state['status'] != 'paused':
            break
    outputs = state.pop('outputs')
    state.update(commit=PIN, executed_this_invocation=executed, model_attempts=0, fresh_scanner_runs=0,
                 recorded_analyzer_runs=outputs.get('investigate', {}).get('fresh_analyzer_runs'),
                 relationship_counts=outputs.get('associate', {}).get('relationship_counts'),
                 review_questions=len(outputs.get('review', {}).get('items', [])),
                 compliance_status=outputs.get('review', {}).get('status'))
    print(json.dumps(state, indent=2))
    return 0 if state['status'] in ('paused', 'review_ready') else 2


if __name__ == '__main__':
    sys.exit(main())
