"""Run baseline and receiver evidence on a pinned public Java digest row."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from replay_config_investigations import ROOT, PIN, RECORD, SOURCE, RESOURCE, git
from app.config_investigation import ConfigScope, investigate_binding
from app.java_flow_claims import compiled_verifier
from app.digest_purpose import compiled_use_probe
from app.digest_destination import compiled_receiver_probe, investigate_destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--row", type=int, default=0)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = git(ROOT, "cat-file", "blob", RECORD + ":docs/research/config-snapshot/bindings.tsv")
    sources = frozenset(p for p in git(args.checkout, "ls-tree", "-r", "--name-only", "-z", PIN,
                                      "--", SOURCE).decode("utf-8").split("\0")
                        if p.startswith(SOURCE) and p.endswith(".java"))
    scope = ConfigScope(PIN, hashlib.sha256(raw).hexdigest(), sources, {RESOURCE: (1, 7)})
    with tempfile.TemporaryDirectory() as tmp, compiled_verifier() as flow, compiled_use_probe() as use, compiled_receiver_probe() as receiver:
        artifact = Path(tmp)/"bindings.tsv"
        artifact.write_bytes(raw)
        investigation = investigate_binding(args.checkout, scope, artifact, args.row)
        result = investigate_destination(args.checkout, investigation, "src/main/resources",
                                         flow, use, receiver)
    with args.output.open("x") as out:
        json.dump(result, out, indent=2, allow_nan=False)
        out.write("\n")
    print(json.dumps({k: result[k] for k in ("schema", "commit", "mode", "model_attempts",
                    "facts", "events", "A4", "limitations")}, indent=2))


if __name__ == "__main__":
    main()
