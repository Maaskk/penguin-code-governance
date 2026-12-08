"""Standalone consumer validation for appsec.delegation-receipt.v1.

No engine execution, checkout, network or credential access. A digest binds
the admitted payload, not the producer's identity or semantic correctness.
"""
import hashlib
import json
import re

PIN="cf1a3e951c25e07dee587d5d6f5474f22f81928c"
REPO="OWASP-Benchmark/BenchmarkJava"
MODEL="qwen/qwen3.8-27b"
SOURCE="src/main/java/org/owasp/benchmark/testcode/"
TOOLS=("trace_collection_to_sql","inspect_sql_argument")
KINDS=("string_literal_question_mark","string_literal","other_literal","plus_expression",
       "identifier","member_select","method_invocation","other_expression")
LIMITATIONS=["trusted_local_records_not_attestation","no_vulnerability_verdict",
             "development_cohort","not_independent_autonomous_agents"]
MAX_BYTES=65536


def require(ok):
    if not ok:
        raise ValueError("Invalid delegation receipt")


def exact(value,keys):
    require(isinstance(value,dict) and set(value)==set(keys.split()))


def integer(value,lo,hi):
    return type(value) is int and lo<=value<=hi


def hex_id(value):
    return isinstance(value,str) and re.fullmatch(r"[0-9a-f]{64}",value) is not None


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()


def refs(value):
    require(isinstance(value,list) and len(value)<=300 and all(hex_id(v) for v in value))
    require(len(value)==len(set(value)))


def verify_delegation(envelope,*,repository,commit):
    """Validate scope and review-only semantics before trusted publisher admission."""
    exact(envelope,"payload sha256")
    p=envelope["payload"]
    exact(p,"schema repository commit mode model goal action tool subject result task_sha256 result_sha256 baseline_sha256 view_sha256 runtime_sha256 tool_executions usage review_required status question limitations")
    require(p["schema"]=="appsec.delegation-receipt.v1" and p["repository"]==repository==REPO and p["commit"]==commit==PIN)
    require(p["mode"] in ("local_policy","hosted") and p["goal"] in ("coverage_gap","argument_shape","evidence_gap"))
    require(p["review_required"] is True and p["status"]=="insufficient_evidence" and p["limitations"]==LIMITATIONS)
    require(all(hex_id(p[k]) for k in ("baseline_sha256","view_sha256","runtime_sha256")))
    u=p["usage"]
    exact(u,"requests prompt_tokens completion_tokens total_tokens request_sha256")
    require(integer(u["prompt_tokens"],0,4096) and integer(u["completion_tokens"],0,50)
            and integer(u["total_tokens"],0,4096) and u["total_tokens"]==u["prompt_tokens"]+u["completion_tokens"])
    if p["mode"]=="hosted":
        require(p["model"]==MODEL and integer(u["requests"],1,1) and hex_id(u["request_sha256"]))
    else:
        require(p["model"] is None and integer(u["requests"],0,0) and u["total_tokens"]==0 and u["request_sha256"] is None)
    action=p["action"]
    if action=="stop":
        require(integer(p["tool_executions"],0,0) and all(p[k] is None for k in ("tool","subject","result","task_sha256","result_sha256")))
        require(p["question"]=="obtain_investigation_evidence")
    else:
        require(isinstance(action,str) and re.fullmatch(r"t[1-8]",action) is not None)
        require(integer(p["tool_executions"],1,1) and p["tool"] in TOOLS)
        require(hex_id(p["task_sha256"]) and hex_id(p["result_sha256"]))
        subject=p["subject"]
        exact(subject,"path source_sha256 call_lines")
        path=subject["path"]
        require(isinstance(path,str) and re.fullmatch(re.escape(SOURCE)+r"BenchmarkTest[0-9]{5}\.java",path) is not None)
        require(hex_id(subject["source_sha256"]))
        lines=subject["call_lines"]
        require(isinstance(lines,list) and 1<=len(lines)<=100 and all(integer(n,1,2147483647) for n in lines))
        r=p["result"]
        if p["tool"]==TOOLS[0]:
            exact(r,"kind dependency_witnesses citation_ids")
            require(r["kind"]=="dependency_witnesses" and integer(r["dependency_witnesses"],0,100))
            refs(r["citation_ids"])
            require(bool(r["citation_ids"])==bool(r["dependency_witnesses"]))
            require(p["question"]=="assess_dependency_origin_and_sql_semantics")
        else:
            exact(r,"kind status observation argument_range citation_ids")
            require(r["kind"]=="sql_first_argument_shape" and len(lines)==1)
            refs(r["citation_ids"])
            if r["status"]=="insufficient_evidence":
                require(r["observation"]=="unknown" and r["argument_range"] is None and r["citation_ids"]==[])
            else:
                require(r["status"]=="syntactic_observation" and r["observation"] in KINDS)
                bounds=r["argument_range"]
                require(isinstance(bounds,list) and len(bounds)==2 and all(integer(n,1,2147483647) for n in bounds))
                require(lines[0]<=bounds[0]<=bounds[1] and bounds[1]-bounds[0]<80 and 1<=len(r["citation_ids"])<=2)
            require(p["question"]=="assess_query_construction_and_actual_parameter_binding")
    raw=canonical(p)
    require(len(raw)<=MAX_BYTES and envelope["sha256"]==hashlib.sha256(raw).hexdigest())
    return p
