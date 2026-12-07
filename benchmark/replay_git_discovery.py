"""Read an authorized list of Java paths at an exact Git commit."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.git_discovery import discover_revision

if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('checkout', type=Path)
    cli.add_argument('commit')
    cli.add_argument('paths', type=Path, help='JSON array of authorized repository-relative Java paths')
    cli.add_argument('--output', type=Path, required=True)
    args = cli.parse_args()
    result = discover_revision(args.checkout, args.commit, json.loads(args.paths.read_text()))
    with args.output.open('x') as out:
        json.dump(result, out, indent=2)
    print(json.dumps({k: v for k, v in result.items() if k not in ('candidates', 'citations', 'scope')}, indent=2))
    sys.exit(0 if result['discovered'] else 2)
