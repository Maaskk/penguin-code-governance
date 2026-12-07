"""Advance a single archived configuration investigation in a separate process."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from replay_config_investigations import ROOT, PIN, RECORD, SOURCE, RESOURCE, git
from app.config_investigation import ConfigScope
from app.durable_investigation import advance_binding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("--row", type=int, default=0)
    args = parser.parse_args()
    raw = git(ROOT, "cat-file", "blob", RECORD + ":docs/research/config-snapshot/bindings.tsv")
    sources = frozenset(p for p in git(args.checkout, "ls-tree", "-r", "--name-only", "-z", PIN, "--", SOURCE)
                        .decode("utf-8").split("\0") if p.startswith(SOURCE) and p.endswith(".java"))
    scope = ConfigScope(PIN, hashlib.sha256(raw).hexdigest(), sources, {RESOURCE: (1, 7)})
    with tempfile.TemporaryDirectory() as tmp:
        artifact = Path(tmp) / "bindings.tsv"
        artifact.write_bytes(raw)
        result = advance_binding(args.database, f"config-{args.row}", "OWASP-Benchmark/BenchmarkJava",
                                 args.checkout, scope, artifact, args.row)
    print(json.dumps({**{k: result[k] for k in ("run_id", "commit", "mode", "status", "reason",
                                             "model_requests", "review_required", "events", "missing_targets")},
                      "citation_ids": {k: v["id"] for k, v in result["evidence"].items()}}, indent=2))


if __name__ == "__main__":
    main()
