"""One-case SQL investigation selection. Trusted local development artifacts.

The chooser receives enums and opaque case IDs, never paths, source, labels or
the already measured dependency outcomes. A local tool re-runs on the selected
immutable file. The fixed reference is not a held-out evaluation.
"""
from collections import defaultdict
import hashlib
import json
import re

from .durable_workflow import advance
from .sqli_benchmark import PIN, RULES
from .sqli_audit import ARTIFACT_SHA256

STAGES = ("decision", "investigate", "review")
ORIGINS = {"identifier_origin", "literal_origin", "unresolved"}
FLAGS = {"both", "sink_only", "taint_only", "neither"}


def require(ok):
    if not ok:
        raise ValueError("Invalid SQL selection contract")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def candidate_view(report, names):
    """Select up to four diverse representatives without consulting A3 links."""
    require(report["schema"] == "appsec.sql-role-result.v1" and report["commit"] == PIN)
    require(report["artifact_sha256"] == ARTIFACT_SHA256 and report["model_attempts"] == 0)
    require(report["state"]["status"] == "review_ready")
    out = report["state"]["outputs"]
    a1, a2, a3 = (out[r] for r in ("A1", "A2", "A3"))
    require(all(v["commit"] == PIN and v["role"] == r
                for v,r in zip((a1,a2,a3),("A1","A2","A3"))))
    require(a1["files"] == sorted(names) and len(names) == len(set(names)) == 100)
    alerts, calls, reads = defaultdict(set), defaultdict(set), defaultdict(set)
    for row in a1["observations"]:
        require(row["file"] in names and row["rule"] in RULES)
        alerts[row["file"]].add(row["rule"])
    for row in a2["calls"]:
        require(row["file"] in names and row["kind"] in {"jdbc_call","framework_call"})
        calls[row["file"]].add(row["kind"])
    for row in a3["collection_reads"]:
        require(row["file"] in names and row["kind"] in ORIGINS)
        reads[row["file"]].add(row["kind"])
    groups = {}
    for name in sorted(names):
        if not reads[name] or not calls[name]:
            continue
        flag = ("both" if len(alerts[name]) == 2 else "sink_only" if RULES[0] in alerts[name]
                else "taint_only" if RULES[1] in alerts[name] else "neither")
        origin = ("identifier_origin" if "identifier_origin" in reads[name]
                  else "unresolved" if "unresolved" in reads[name] else "literal_origin")
        group = (flag,origin)
        groups.setdefault(group,name)
    # Prefer diversity in scanner status, then origin. Not an optimal ranking.
    flag_order = ("neither","sink_only","both","taint_only")
    origin_order = ("identifier_origin","literal_origin","unresolved")
    ordered = [(f,o) for o in origin_order for f in flag_order if (f,o) in groups]
    distinct, rest = [], []
    for group in ordered:
        (distinct if group[0] not in {x[0] for x in distinct} else rest).append(group)
    selected = (distinct+rest)[:4]
    mapping, candidates = {}, []
    for i,(flag,origin) in enumerate(selected,1):
        key = f"c{i}"
        mapping[key] = groups[flag,origin]
        candidates.append({"id":key,"scanner":flag,"collection_origin":origin})
    view = {"schema":"appsec.sql-selection-view.v1","budget":1,"candidates":candidates}
    validate_view(view)
    return view,mapping


def validate_view(view):
    require(isinstance(view,dict) and set(view)=={"schema","budget","candidates"})
    require(view["schema"]=="appsec.sql-selection-view.v1" and type(view["budget"]) is int and view["budget"]==1)
    rows = view["candidates"]
    require(isinstance(rows,list) and len(rows)<=4)
    for i,row in enumerate(rows,1):
        require(isinstance(row,dict) and set(row)=={"id","scanner","collection_origin"})
        require(row["id"]==f"c{i}" and row["scanner"] in FLAGS and row["collection_origin"] in ORIGINS)
    require(len({(r["scanner"],r["collection_origin"]) for r in rows})==len(rows))
    return [r["id"] for r in rows]+["stop"]


def choose_local(view):
    validate_view(view)
    rows = view["candidates"]
    if not rows:
        return "stop"
    # Explicit research heuristic, not a severity or vulnerability decision.
    ranks = {"neither":0,"sink_only":1,"taint_only":2,"both":3}
    origins = {"identifier_origin":0,"unresolved":1,"literal_origin":2}
    return min(rows,key=lambda r:(origins[r["collection_origin"]],ranks[r["scanner"]],r["id"]))["id"]


def advance_selection(database, contract, view, mapping, execute_tool, *, hosted_choose=None):
    allowed = validate_view(view)
    require(contract["schema"]=="appsec.sql-selection.v1" and contract["commit"]==PIN)
    require(contract["view_sha256"]==digest(view) and contract["mapping_sha256"]==digest(mapping))
    require(set(mapping)==set(allowed)-{"stop"})
    require(len(set(mapping.values()))==len(mapping) and all(
        isinstance(n,str) and re.fullmatch(r"BenchmarkTest[0-9]{5}\.java",n) for n in mapping.values()))
    mode = contract["mode"]
    require(mode in ("local_policy","hosted") and (hosted_choose is not None)==(mode=="hosted"))

    def execute(stage, outputs):
        if stage=="decision":
            if not view["candidates"]:
                return {"status":"no_candidates","action":"stop","origin":"local_policy","decision_invocations":0,"accepted_responses":0}
            if mode=="local_policy":
                action=choose_local(view)
                return {"status":"accepted","action":action,"origin":mode,"decision_invocations":0,"accepted_responses":0}
            from .claim_provider import ProviderUnavailable, safe_reason
            try:
                action=hosted_choose(json.loads(canonical(view)))
                require(isinstance(action,str) and action in allowed)
            except ProviderUnavailable as exc:
                return {"status":"provider_unavailable","action":"stop","origin":mode,
                        "reason":safe_reason(exc),"decision_invocations":1,"accepted_responses":0}
            except (ValueError,TypeError,KeyError):
                return {"status":"invalid_decision","action":"stop","origin":mode,
                        "decision_invocations":1,"accepted_responses":0}
            return {"status":"accepted","action":action,"origin":mode,"decision_invocations":1,"accepted_responses":1}
        if stage=="investigate":
            decision=outputs["decision"]
            action=decision["action"]
            require(action in allowed)
            if decision["status"]!="accepted" or action=="stop":
                return {"status":"not_executed","tool_executions":0,"links":[]}
            result=execute_tool(mapping[action])
            require(isinstance(result,list) and len(result)<=100)
            for item in result:
                require(item["file"]==mapping[action] and item["status"]=="local_may_dependency")
                require(item["origin"] in ORIGINS and item["review_required"] is True)
                require(isinstance(item["citation_ids"],list) and bool(item["citation_ids"]) and all(
                    isinstance(ref,str) and re.fullmatch(r"[0-9a-f]{64}",ref) for ref in item["citation_ids"]))
            return {"status":"executed","tool":"trace_collection_to_sql","case":action,
                    "tool_executions":1,"links":result}
        if stage=="review":
            investigation=outputs["investigate"]
            return {"status":"insufficient_evidence","review_required":True,
                    "new_local_dependency_witnesses":len(investigation["links"]),
                    "question":"evaluate_source_origin_and_sql_argument_semantics"}
        raise ValueError("Unknown stage")
    return advance(database,contract,execute,stages=STAGES)
