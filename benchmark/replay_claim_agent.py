"""Advance a bounded claim investigation on one archived public observation."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from replay_config_investigations import ROOT, PIN, RECORD, SOURCE, RESOURCE, git
from app.config_investigation import ConfigScope, investigate_binding
from app.claim_agent import advance_claims
from app.java_flow_claims import compiled_verifier


def fixture_choice(view):
    if any(status != "supported" for status in view["claims"].values()):
        return "stop"
    return next((tool for tool in ("verify_resource", "verify_flow") if tool in view["allowed"]), "stop")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("--row", type=int, default=0)
    parser.add_argument("--mode", choices=("deterministic", "scripted_fixture", "hosted"), default="deterministic")
    parser.add_argument("--policy", choices=("local-v1", "evidence-first-v2"), default="local-v1")
    args = parser.parse_args()
    raw = git(ROOT, "cat-file", "blob", RECORD + ":docs/research/config-snapshot/bindings.tsv")
    sources = frozenset(p for p in git(args.checkout, "ls-tree", "-r", "--name-only", "-z", PIN, "--", SOURCE)
                        .decode("utf-8").split("\0") if p.startswith(SOURCE) and p.endswith(".java"))
    scope = ConfigScope(PIN, hashlib.sha256(raw).hexdigest(), sources, {RESOURCE: (1, 7)})
    with tempfile.TemporaryDirectory() as tmp, compiled_verifier() as command:
        artifact = Path(tmp) / "bindings.tsv"
        artifact.write_bytes(raw)
        investigation = investigate_binding(args.checkout, scope, artifact, args.row)
        result = advance_claims(args.database, f"{args.mode}-{args.row}", "OWASP-Benchmark/BenchmarkJava",
                                args.checkout, investigation, "src/main/resources", command,
                                mode=args.mode, policy_id=args.policy,
                                choose=fixture_choice if args.mode == "scripted_fixture" else None)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
