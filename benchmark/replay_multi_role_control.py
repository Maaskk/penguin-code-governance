"""Run or resume the frozen public multi-role integration control locally."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import tempfile

from replay_config_investigations import ROOT, PIN, RECORD, SOURCE, RESOURCE, git
from replay_investigations import replay as replay_scanners, ARTIFACTS
from app.config_investigation import ConfigBindingError, ConfigScope, investigate_binding
from app.digest_cohort import validate_manifest, sha256
from app.digest_destination import compiled_receiver_probe, investigate_destination
from app.digest_purpose import compiled_use_probe
from app.java_flow_claims import compiled_verifier
from app.multi_role_control import advance_roles, ROLES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("--one-stage", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error("output already exists")
    raw = git(ROOT, "cat-file", "blob", RECORD + ":docs/research/config-snapshot/bindings.tsv")
    manifest_path = ROOT/"docs/research/digest-cohort-v1.json"
    manifest = json.loads(manifest_path.read_text())
    cases = validate_manifest(manifest, raw)
    sources = frozenset(p for p in git(args.checkout, "ls-tree", "-r", "--name-only", "-z", PIN,
                                      "--", SOURCE).decode("utf-8").split("\0")
                        if p.startswith(SOURCE) and p.endswith(".java"))
    scope = ConfigScope(PIN, hashlib.sha256(raw).hexdigest(), sources, {RESOURCE: (1,7)})
    files = sorted([*(ROOT/"app").rglob("*.py"), *(ROOT/"app/java").glob("*.java"),
                    Path(__file__).resolve(), ROOT/"benchmark/replay_config_investigations.py",
                    ROOT/"benchmark/replay_investigations.py", ROOT/"benchmark/planner/development-files.txt",
                    manifest_path, *(ROOT/"docs/research/r0"/f"head-{tool}.sarif" for tool in ARTIFACTS)])
    contract = {"schema": "appsec.multi-role-control.v1", "repository": manifest["repository"],
                "commit": PIN, "checkout": str(args.checkout.resolve()), "cases": cases,
                "manifest_sha256": sha256(manifest), "artifact_sha256": scope.artifact_sha256,
                "runtime_hashes": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                   for p in files}}
    executed = []
    with ExitStack() as stack:
        compiled = None
        def scan():
            executed.append("A1:archive_replay")
            return replay_scanners(args.checkout)

        def investigate(case):
            nonlocal compiled
            if compiled is None:
                tmp = stack.enter_context(tempfile.TemporaryDirectory())
                artifact = Path(tmp)/"bindings.tsv"
                artifact.write_bytes(raw)
                compiled = (artifact, stack.enter_context(compiled_verifier()),
                            stack.enter_context(compiled_use_probe()),
                            stack.enter_context(compiled_receiver_probe()))
            artifact, flow, use, receiver = compiled
            executed.append(f"A3:case-{case['row']:03d}")
            try:
                inv = investigate_binding(args.checkout, scope, artifact, case["row"])
            except ConfigBindingError:
                return None
            if inv["status"] != "evidence_ready":
                return None
            if inv["binding"]["source"] != case["source"] or inv["binding"]["sink_line"] != case["sink_line"]:
                raise ValueError("Case binding changed")
            return investigate_destination(args.checkout, inv, "src/main/resources",
                                           flow, use, receiver)

        for _ in range(1 if args.one_stage else len(ROLES)):
            state = advance_roles(args.database, contract, cases, scan, investigate)
            if state["status"] != "paused":
                break
    result = {"schema": "appsec.multi-role-control-result.v1", "commit": PIN,
              "mode": "deterministic_multi_role_control", "manifest_sha256": sha256(manifest),
              "state": state, "model_attempts": 0, "fresh_scanner_runs": 0,
              "review_required": True, "limitations": ["development_pilot_not_held_out",
              "archived_scanner_scope_differs_from_pilot", "no_runtime_security_verdict",
              "deterministic_roles_not_autonomous_agents"]}
    if args.output and state["status"] == "review_ready":
        with args.output.open("x") as out:
            json.dump(result, out, indent=2, allow_nan=False)
            out.write("\n")
    outputs = state["outputs"]
    print(json.dumps({"status": state["status"], "completed": state["completed"],
                      "pending_stage": state["pending_stage"], "executed_tools_this_invocation": executed,
                      "A1": outputs.get("A1", {}).get("counts"),
                      "A2": outputs.get("A2", {}).get("relationship_counts"),
                      "A3": outputs.get("A3", {}).get("gate_counts"),
                      "A3_optional_tool_attempts": outputs.get("A3", {}).get("optional_tool_attempts"),
                      "A4": outputs.get("A4", {}).get("question_counts"),
                      "model_attempts": 0, "fresh_scanner_runs": 0, "review_required": True}, indent=2))
    return 0 if state["status"] in ("paused", "review_ready") else 2


if __name__ == "__main__":
    raise SystemExit(main())
