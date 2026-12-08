"""Typed, budgeted A2 -> A3 -> A4 task delegation, local experiment only."""
from collections import defaultdict
import json
import re

from .durable_workflow import advance
from .sql_selection import candidate_view, validate_view, digest, canonical
from .sql_role_control import SOURCE, CALLS, require
from .sql_argument_shape import KINDS, METHODS
from .memory_dispatch import validate_links
from .evidence_memory import hex_id

ROLES=("A2","A3","A4")
TOOLS=("trace_collection_to_sql","inspect_sql_argument")
GOALS=("coverage_gap","argument_shape","evidence_gap")


def catalog(report,names,source):
    view,mapping=candidate_view(report,names)
    by_name=defaultdict(list)
    for call in report["state"]["outputs"]["A2"]["calls"]:
        by_name[call["file"]].append(call)
    tasks=[]
    for case in view["candidates"]:
        name=mapping[case["id"]]
        calls=by_name[name]
        require(1<=len(calls)<=100)
        anchor=source.lookup(SOURCE+name,1,1)
        for call in calls:
            require(call["kind"] in CALLS and call["detail"] in METHODS)
            require(source.lookup(SOURCE+name,call["line"],call["line"])["id"]==call["citation_id"])
        for tool in TOOLS:
            if tool=="inspect_sql_argument" and len(calls)!=1:
                continue
            tasks.append({"id":f"t{len(tasks)+1}","case":case["id"],"tool":tool,
                          "scanner":case["scanner"],"collection_origin":case["collection_origin"],
                          "file":name,"source_sha256":anchor["sha256"],"calls":calls})
    return tasks


def decision_view(tasks,goal):
    require(goal in GOALS and isinstance(tasks,list) and len(tasks)<=8)
    for i,t in enumerate(tasks,1):
        require(t["id"]==f"t{i}" and t["tool"] in TOOLS)
        require(re.fullmatch(r"c[1-4]",t["case"]) is not None)
        require(t["scanner"] in ("both","sink_only","taint_only","neither"))
        require(t["collection_origin"] in ("identifier_origin","literal_origin","unresolved"))
        require(re.fullmatch(r"BenchmarkTest[0-9]{5}\.java",t["file"]) is not None and hex_id(t["source_sha256"]))
        require(1<=len(t["calls"])<=100 and all(c["file"]==t["file"] for c in t["calls"]))
        require(t["tool"]!="inspect_sql_argument" or len(t["calls"])==1)
    require(len({(t["case"],t["tool"]) for t in tasks})==len(tasks))
    return {"schema":"appsec.delegation-view.v1","goal":goal,"budget":1,
            "candidates":[{k:t[k] for k in ("id","case","tool","scanner","collection_origin")} for t in tasks]}


def choose_local_task(view):
    prefer=TOOLS[1] if view["goal"]=="argument_shape" else TOOLS[0]
    candidates=[t for t in view["candidates"] if t["tool"]==prefer]
    if not candidates:
        return "stop"
    return min(candidates,key=lambda t:(
        {"identifier_origin":0,"unresolved":1,"literal_origin":2}[t["collection_origin"]],
        {"neither":0,"sink_only":1,"taint_only":2,"both":3}[t["scanner"]],t["id"]))["id"]


def verify_result(task,result,source):
    require(source.lookup(SOURCE+task["file"],1,1)["sha256"]==task["source_sha256"])
    if task["tool"]==TOOLS[0]:
        citations=validate_links(result,task["file"],source,task["source_sha256"])
        calls={c["id"]:c for c in task["calls"]}
        require(len(calls)==len(task["calls"]))
        for row in result:
            call=calls[row["call_id"]]
            require(row["sink_line"]==call["line"] and row["candidate_alert_ids"]==call["candidate_alert_ids"]
                    and call["citation_id"] in row["citation_ids"])
        return {"kind":"dependency_witnesses","links":result,
                "citation_ids":[c["id"] for c in citations],"review_required":True}
    require(set(result)=={"status","observation","argument_range","citation_ids","review_required"})
    require(result["review_required"] is True)
    if result["status"]=="insufficient_evidence":
        require(result["observation"]=="unknown" and result["argument_range"] is None and result["citation_ids"]==[])
    else:
        require(result["status"]=="syntactic_observation" and result["observation"] in KINDS)
        call=task["calls"][0]
        bounds=result["argument_range"]
        require(isinstance(bounds,list) and len(bounds)==2 and all(type(n) is int for n in bounds))
        start,end=bounds
        require(call["line"]<=start<=end and end-start<80)
        anchor=source.lookup(SOURCE+task["file"],call["line"],call["line"])
        citation=source.lookup(SOURCE+task["file"],start,end)
        require(anchor["id"]==call["citation_id"] and anchor["sha256"]==citation["sha256"]==task["source_sha256"])
        require(result["citation_ids"]==sorted({anchor["id"],citation["id"]}))
    return dict(result,kind="sql_first_argument_shape")


def advance_delegation(database,contract,tasks,source,workers,*,fixture_choose=None,hosted_choose=None):
    require(contract["schema"]=="appsec.task-delegation.v1" and contract["commit"]==source.commit)
    require(contract["catalog_sha256"]==digest(tasks))
    require(contract["mode"] in ("local_policy","scripted_fixture","hosted") and
            (fixture_choose is not None)==(contract["mode"]=="scripted_fixture") and
            (hosted_choose is not None)==(contract["mode"]=="hosted"))
    require(set(workers)==set(TOOLS))
    view=decision_view(tasks,contract["goal"])
    require(contract["view_sha256"]==digest(view))
    by_id={t["id"]:t for t in tasks}

    def execute(role,outputs):
        if role=="A2":
            decision={"model_invocations":0,"accepted_responses":0}
            if hosted_choose is not None and not view["candidates"]:
                action="stop"
                decision["status"]="no_candidates"
            elif hosted_choose is not None:
                from .claim_provider import ProviderUnavailable, safe_reason
                decision["model_invocations"]=1
                try:
                    action=hosted_choose(json.loads(canonical(view)))
                    require(isinstance(action,str) and action in set(by_id)|{"stop"})
                except ProviderUnavailable as exc:
                    action="stop"
                    decision.update(status="provider_unavailable",reason=safe_reason(exc))
                except (ValueError,TypeError,KeyError):
                    action="stop"
                    decision["status"]="invalid_decision"
                else:
                    decision.update(status="accepted",accepted_responses=1)
            else:
                action=choose_local_task(view) if fixture_choose is None else fixture_choose(json.loads(canonical(view)))
                require(isinstance(action,str) and action in set(by_id)|{"stop"})
                decision["status"]="accepted"
            if action=="stop":
                return {"role":"A2","action":"stop","task":None,"origin":contract["mode"],"decision":decision}
            # Store explicit role-to-role message and bind its immutable inputs.
            body={"sender":"A2","recipient":"A3","commit":source.commit,
                  "budget":1,"task":by_id[action]}
            return {"role":"A2","action":action,"task":body,"task_sha256":digest(body),"origin":contract["mode"],"decision":decision}
        if role=="A3":
            a2=outputs["A2"]
            if a2["action"]=="stop":
                return {"role":"A3","status":"not_selected","tool_executions":0,"result":None}
            body=a2["task"]
            require(digest(body)==a2["task_sha256"] and body=={
                "sender":"A2","recipient":"A3","commit":source.commit,
                "budget":1,"task":by_id[a2["action"]]})
            t=body["task"]
            result=verify_result(t,workers[t["tool"]](json.loads(canonical(t))),source)
            response={"sender":"A3","recipient":"A4","task_sha256":a2["task_sha256"],
                      "commit":source.commit,"tool":t["tool"],"result":result}
            return {"role":"A3","status":"executed","tool_executions":1,
                    "result":response,"result_sha256":digest(response)}
        if role=="A4":
            a3=outputs["A3"]
            response=a3["result"]
            if response is not None:
                require(digest(response)==a3["result_sha256"] and
                        response["task_sha256"]==outputs["A2"]["task_sha256"])
            question=("obtain_investigation_evidence" if response is None else
                      "assess_dependency_origin_and_sql_semantics" if response["tool"]==TOOLS[0] else
                      "assess_query_construction_and_actual_parameter_binding")
            return {"role":"A4","status":"insufficient_evidence","review_required":True,
                    "question":question,"result_sha256":a3.get("result_sha256"),
                    "citation_ids":response["result"]["citation_ids"] if response else []}
        raise ValueError("Unknown role")
    return advance(database,contract,execute,stages=ROLES)
