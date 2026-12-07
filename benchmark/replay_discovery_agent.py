"""Run the local discovery controller on a previously staged public corpus."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.discovery_agent import run_discovery


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('folder', type=Path)
    cli.add_argument('--output', type=Path, required=True)
    cli.add_argument('--citation-budget', type=int, default=64)
    args = cli.parse_args()
    manifest = json.loads((args.folder / 'manifest.json').read_text())
    result = run_discovery(args.folder / 'source', manifest, citation_budget=args.citation_budget)
    with args.output.open('x') as out:
        json.dump(result, out, indent=2)
    print(json.dumps({k:v for k,v in result.items() if k not in ('candidates','citations')}, indent=2))
    return 0 if result['discovered'] else 2


if __name__ == '__main__':
    sys.exit(main())
