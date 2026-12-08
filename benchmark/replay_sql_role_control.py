"""Durable SQL evidence replay on the original 100-file development cohort."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.sqli_benchmark import PIN, LABEL_BLOB, SEED, select_cohort
from app.sqli_audit import ARTIFACT_SHA256
from app.source_evidence import GitEvidence
from app.sql_evidence import inventory as sql_inventory
from app.collection_evidence import inventory as collection_inventory
from app.sql_read_flow import trace
from app.sql_role_control import SOURCE, ROLES, recorded_scan, advance_sql


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout", type=Path)
    p.add_argument("baseline", type=Path, help="Original baseline directory or audit evidence ZIP")
    p.add_argument("database", type=Path)
    p.add_argument("--one-stage", action="store_true")
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    if args.output and args.output.exists():
        p.error("output exists")
    raw = recorded_scan(args.baseline)
    source = GitEvidence(args.checkout, PIN)
    if source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip() != LABEL_BLOB:
        raise ValueError("Unexpected label revision")
    # Labels select the already frozen development cohort only; discard values.
    names = sorted(select_cohort(source._git("cat-file","blob",LABEL_BLOB)))
    anchors = {n: source.lookup(SOURCE+n,1,1) for n in names}
    hashes = {n: a["sha256"] for n,a in anchors.items()}
    scope = [{"file":n,"sha256":hashes[n]} for n in names]
    files = [*(ROOT/"app").rglob("*.py"), *(ROOT/"app/java").glob("*.java"), Path(__file__).resolve()]
    contract = {"schema":"appsec.sql-role-control.v1","commit":PIN,
                "repository":"OWASP-Benchmark/BenchmarkJava","checkout":str(args.checkout.resolve()),
                "artifact_sha256":ARTIFACT_SHA256,"selection_seed":SEED,"source_hashes":hashes,
                "runtime_hashes":{str(f.relative_to(ROOT)):hashlib.sha256(f.read_bytes()).hexdigest()
                                  for f in sorted(files)}}
    executed = []
    with ExitStack() as stack:
        folder = None
        def staged():
            nonlocal folder
            if folder is None:
                folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                for name,anchor in anchors.items():
                    body = source._git("cat-file","blob",anchor["blob"])
                    if hashlib.sha256(body).hexdigest() != hashes[name]:
                        raise ValueError("Source digest mismatch")
                    (folder/name).write_bytes(body)
            return folder
        def scan():
            executed.append("A1:recorded_semgrep")
            return json.loads(raw)
        def inventory():
            executed.append("A2:sql_inventory")
            return sql_inventory(staged(),scope)
        def dependencies():
            executed.append("A3:collection_and_sql_dependency")
            return collection_inventory(staged(),scope), trace(staged(),scope)
        for _ in range(1 if args.one_stage else len(ROLES)):
            state = advance_sql(args.database,contract,source,hashes,scan,inventory,dependencies)
            if state["status"] != "paused":
                break
    result = {"schema":"appsec.sql-role-result.v1","commit":PIN,"artifact_sha256":ARTIFACT_SHA256,
              "scope":"100_file_sql_development_cohort","state":state,"model_attempts":0,
              "fresh_scanner_runs":0,"review_required":True,
              "limitations":["development_not_held_out","same_line_or_range_candidate_only",
                             "syntactic_dependency_not_vulnerability","deterministic_roles_not_autonomous_agents"]}
    if args.output and state["status"] == "review_ready":
        with args.output.open("x") as out:
            json.dump(result,out,indent=2,allow_nan=False)
            out.write("\n")
    o = state["outputs"]
    a2,a3 = o.get("A2",{}),o.get("A3",{})
    print(json.dumps({"status":state["status"],"completed":state["completed"],
                      "executed_tools_this_invocation":executed,
                      "A1_rule_counts":o.get("A1",{}).get("rule_counts"),
                      "A2_call_relationships":a2.get("relationship_counts"),
                      "A2_unmatched_alerts":len(a2.get("scanner_alerts_without_call_overlap",[])),
                      "A3_links":len(a3.get("links",[])),"A3_origins":a3.get("origin_counts"),
                      "A4_questions":o.get("A4",{}).get("question_counts"),
                      "model_attempts":0,"fresh_scanner_runs":0,"review_required":True},indent=2))
    return 0 if state["status"] in ("paused","review_ready") else 2


if __name__ == "__main__":
    raise SystemExit(main())
