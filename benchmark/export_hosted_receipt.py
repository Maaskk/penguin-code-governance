"""Export a saved one-request hosted replay; no provider network access."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from replay_config_investigations import ROOT, PIN, RECORD, SOURCE, RESOURCE, git
from app.config_investigation import ConfigScope, investigate_binding
from app.hosted_receipt import export_receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("agent_db", type=Path)
    parser.add_argument("ledger_db", type=Path)
    parser.add_argument("--row", type=int, default=0)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = git(ROOT, "cat-file", "blob", RECORD + ":docs/research/config-snapshot/bindings.tsv")
    sources = frozenset(p for p in git(args.checkout, "ls-tree", "-r", "--name-only", "-z", PIN, "--", SOURCE)
                        .decode("utf-8").split("\0") if p.startswith(SOURCE) and p.endswith(".java"))
    scope = ConfigScope(PIN, hashlib.sha256(raw).hexdigest(), sources, {RESOURCE: (1, 7)})
    with tempfile.TemporaryDirectory() as tmp:
        artifact = Path(tmp) / "bindings.tsv"
        artifact.write_bytes(raw)
        investigation = investigate_binding(args.checkout, scope, artifact, args.row)
    receipt = export_receipt(args.agent_db, args.ledger_db, f"hosted-{args.row}", investigation)
    with args.output.open("x") as out:
        json.dump(receipt, out, indent=2)
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
