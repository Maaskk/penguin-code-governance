"""Durable local SQL dispatch with exact-scope evidence reuse.

Historical recall is explicit. A current-runtime miss permits one fresh tool
execution. A historical miss defers, and invalid memory fails closed.
"""
from .durable_workflow import advance
from .evidence_memory import recall, validate_scope, require, hex_id, citation_locations
from .sql_selection import validate_view, choose_local, digest, ORIGINS
from .sql_role_control import SOURCE
from pathlib import Path
import re

STAGES = ("decision", "investigate", "review")


def validate_links(links, name, source, source_hash):
    require(isinstance(links,list) and len(links)<=100)
    refs=set()
    for row in links:
        require(set(row)=={"file","read_line","sink_line","call_id","origin","status",
                           "candidate_alert_ids","citation_ids","review_required"})
        require(row["file"]==name and row["origin"] in ORIGINS
                and row["status"]=="local_may_dependency" and row["review_required"] is True)
        require(all(type(row[k]) is int and row[k]>0 for k in ("read_line","sink_line")))
        require(isinstance(row["call_id"],str) and re.fullmatch(r"sql-call-[0-9]+",row["call_id"]))
        require(isinstance(row["candidate_alert_ids"],list) and all(
            isinstance(x,str) and re.fullmatch(r"semgrep-[0-9]+",x) for x in row["candidate_alert_ids"]))
        require(isinstance(row["citation_ids"],list) and bool(row["citation_ids"])
                and all(hex_id(x) for x in row["citation_ids"]))
        refs.update(row["citation_ids"])
    citations=citation_locations(source,SOURCE+name,sorted(refs)) if refs else []
    require(all(c["sha256"]==source_hash for c in citations))
    line_ids={c["start"]:c["id"] for c in citations}
    for row in links:
        require(all(line_ids.get(row[k]) in row["citation_ids"] for k in ("read_line","sink_line")))
    return citations


def advance_dispatch(database, memory, contract, view, mapping, source, execute_tool):
    allowed=validate_view(view)
    require(contract["schema"]=="appsec.memory-dispatch.v1")
    scope,current=contract["scope"],contract["current_scope"]
    validate_scope(scope)
    validate_scope(current)
    mode=contract["mode"]
    require(mode in ("historical","current"))
    require(all(scope[k]==current[k] for k in scope if k!="runtime_sha256"))
    require(mode!="current" or scope==current)
    require(scope["commit"]==source.commit and scope["repository"]=="OWASP-Benchmark/BenchmarkJava")
    require(contract["view_sha256"]==digest(view) and contract["mapping_sha256"]==digest(mapping))
    require(set(mapping)==set(allowed)-{"stop"} and len(set(mapping.values()))==len(mapping))
    require(all(isinstance(n,str) and re.fullmatch(r"BenchmarkTest[0-9]{5}\.java",n) for n in mapping.values()))
    hashes=contract["source_hashes"]
    require(set(hashes)==set(mapping.values()) and all(hex_id(x) for x in hashes.values())
            and digest(hashes)==scope["source_scope_sha256"])
    require(str(Path(memory).resolve())==contract["memory_path"])
    require(Path(database).resolve()!=Path(memory).resolve())
    if Path(database).exists() and Path(memory).exists():
        require(not Path(database).samefile(memory))

    def execute(stage,outputs):
        if stage=="decision":
            return {"action":choose_local(view),"origin":"local_policy"}
        if stage=="investigate":
            action=outputs["decision"]["action"]
            require(action in allowed)
            empty={"links":[],"citation_ids":[],"tool_executions":0,"memory_hits":0,
                   "receipt_sha256":None,"evidence_sha256":None}
            if action=="stop":
                return dict(empty,status="not_selected",subject=None,origin="local_policy")
            name=mapping[action]
            record=recall(memory,scope,name,source)
            if record is not None:
                require(record["source_sha256"]==hashes[name])
                return {"status":"memory_hit","subject":name,"origin":"verified_memory",
                        "links":record["links"],"citation_ids":[c["id"] for c in record["citations"]],
                        "tool_executions":0,"memory_hits":1,
                        "receipt_sha256":record["receipt_sha256"],"evidence_sha256":record["evidence_sha256"]}
            if mode=="historical":
                return dict(empty,status="historical_memory_miss",subject=name,origin="local_policy")
            require(source.lookup(SOURCE+name,1,1)["sha256"]==hashes[name])
            links=execute_tool(name)
            citations=validate_links(links,name,source,hashes[name])
            return {"status":"executed","subject":name,"origin":"fresh_local_analysis",
                    "links":links,"citation_ids":[c["id"] for c in citations],
                    "tool_executions":1,"memory_hits":0,"receipt_sha256":None,
                    "evidence_sha256":digest(links)}
        if stage=="review":
            result=outputs["investigate"]
            return {"status":"insufficient_evidence","review_required":True,
                    "dependency_witnesses_available":len(result["links"]),
                    "fresh_dependency_witnesses":len(result["links"]) if result["status"]=="executed" else 0,
                    "recalled_dependency_witnesses":len(result["links"]) if result["status"]=="memory_hit" else 0,
                    "question":"evaluate_source_origin_and_sql_argument_semantics"}
        raise ValueError("Unknown stage")
    return advance(database,contract,execute,stages=STAGES)
