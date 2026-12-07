"""Link actual archived scanner observations and freshly investigated digest candidates."""
import argparse
from collections import Counter
import json
from pathlib import Path

from replay_investigations import replay, ROOT, PIN, SOURCE
from app.fresh_config import resolve_revision
from app.discovery_correlation import associate


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    paths = [SOURCE + name for name in (ROOT / 'benchmark/planner/development-files.txt').read_text().splitlines()]
    scan = replay(args.checkout)
    followup = resolve_revision(args.checkout, PIN, paths, 'src/main/resources', ['src/main/resources/benchmark.properties'])
    result = associate(scan, followup)
    with args.output.open('x') as out:
        json.dump({'scan': scan, 'followup': followup, 'association': result}, out, indent=2)
    print(json.dumps(dict(commit=PIN, mode=result['mode'], review_required=True,
                          scanner_observations=len(result['scanner_observations']),
                          discovery_candidates=len(result['discovery_candidates']),
                          configuration_statuses=dict(Counter(r['status'] for r in result['configuration_investigations'])),
                          relationship_counts=result['relationship_counts'],
                          fresh_analyzer_runs=followup['fresh_analyzer_runs'], analyzer_status=followup['analyzer_status'],
                          fresh_scanner_runs=0, model_attempts=0,
                          locations=result['links']), indent=2))
