"""Bounded evidence-dependent role feedback loop.

Two different capabilities at most, same immutable subject. Trusted synchronous
workers; no claim that these roles are independently autonomous agents.
"""
import json

from .durable_workflow import advance
from .sql_selection import canonical,digest
from .task_delegation import decision_view,choose_local_task,verify_result,TOOLS
from .sql_role_control import require
from .local_role_model import model_identity,validate_decision

STAGES=("A2_plan","A3_first","A4_feedback","A3_followup","A4_final")
GOALS=("coverage_gap","argument_shape")


def task_message(task,commit,sender,previous=None):
    return {"sender":sender,"recipient":"A3","commit":commit,"task":task,
            "previous_result_sha256":previous}


def run_worker(message,source,worker):
    task=message["task"]
    result=verify_result(task,worker(json.loads(canonical(task))),source)
    body={"sender":"A3","recipient":"A4","commit":source.commit,
          "task_sha256":digest(message),"tool":task["tool"],"result":result}
    return {"status":"executed","tool_executions":1,"response":body,"sha256":digest(body)}


def feedback_view(first_task,first_result,tasks):
    alternatives=[t for t in tasks if t["case"]==first_task["case"] and
                  t["file"]==first_task["file"] and t["source_sha256"]==first_task["source_sha256"]
                  and t["tool"]!=first_task["tool"]]
    require(len(alternatives)<=1)
    r=first_result["response"]["result"]
    if first_task["tool"]==TOOLS[0]:
        fact="dependency_observed" if r["links"] else "dependency_not_observed"
    else:
        fact=r["observation"]
    return {"schema":"appsec.feedback-view.v1","first_tool":first_task["tool"],
            "fact":fact,"budget":1,"allowed":[{"id":t["id"],"tool":t["tool"]} for t in alternatives]}


def choose_feedback(view):
    if not view["allowed"]:
        return "stop"
    fact=view["fact"]
    if fact in ("dependency_observed","identifier","plus_expression","member_select","method_invocation"):
        return view["allowed"][0]["id"]
    return "stop"


def advance_adaptive(database,contract,tasks,source,workers,*,feedback_choose=None,model_choose=None):
    require(contract["schema"]=="appsec.adaptive-delegation.v1" and contract["commit"]==source.commit)
    require(contract["goal"] in GOALS and contract["catalog_sha256"]==digest(tasks))
    require(contract["mode"] in ("local_policy","scripted_fixture","local_model") and
            (feedback_choose is not None)==(contract["mode"]=="scripted_fixture") and
            (model_choose is not None)==(contract["mode"]=="local_model"))
    if model_choose is not None:
        identity=contract["local_model"]
        require(identity==model_identity(identity["model"],identity["model_digest"]))
    require(set(workers)==set(TOOLS))
    view=decision_view(tasks,contract["goal"])
    require(contract["view_sha256"]==digest(view))
    ids={t["id"]:t for t in tasks}
    def checked_result(stage,expected_task):
        require(stage["status"]=="executed" and type(stage["tool_executions"]) is int and stage["tool_executions"]==1)
        response=stage["response"]
        require(digest(response)==stage["sha256"] and response["sender"]=="A3" and
                response["recipient"]=="A4" and response["commit"]==source.commit and
                response["tool"]==expected_task["task"]["tool"] and
                response["task_sha256"]==digest(expected_task))
        return response
    def execute(stage,outputs):
        if stage=="A2_plan":
            model_record=None
            if model_choose is not None and view["candidates"]:
                model_record=model_choose("A2",json.loads(canonical(view)))
                action=validate_decision("A2",view,identity,model_record)
            else:
                action=choose_local_task(view) if model_choose is None else "stop"
            msg=task_message(ids[action],source.commit,"A2") if action!="stop" else None
            return {"role":"A2","action":action,"message":msg,
                    "sha256":digest(msg) if msg else None,"decision_origin":contract["mode"] if model_choose else "local_policy",
                    **({"model_decision":model_record} if model_choose else {})}
        if stage=="A3_first":
            plan=outputs["A2_plan"]
            if plan["action"]=="stop":
                return {"status":"not_selected","tool_executions":0}
            message=task_message(ids[plan["action"]],source.commit,"A2")
            require(message==plan["message"] and digest(message)==plan["sha256"])
            return run_worker(message,source,workers[message["task"]["tool"]])
        if stage=="A4_feedback":
            plan=outputs["A2_plan"]
            first=outputs["A3_first"]
            if first["status"]=="not_selected":
                require(plan["action"]=="stop")
                return {"role":"A4","action":"stop","message":None,"sha256":None,
                        "decision_origin":"local_policy","reason":"no_first_task"}
            checked_result(first,plan["message"])
            decision=feedback_view(plan["message"]["task"],first,tasks)
            model_record=None
            if model_choose is not None and decision["allowed"]:
                model_record=model_choose("A4",json.loads(canonical(decision)))
                action=validate_decision("A4",decision,identity,model_record)
            elif model_choose is not None:
                action="stop"
            else:
                action=choose_feedback(decision) if feedback_choose is None else feedback_choose(json.loads(canonical(decision)))
            require(isinstance(action,str) and action in {t["id"] for t in decision["allowed"]}|{"stop"})
            msg=task_message(ids[action],source.commit,"A4",first["sha256"]) if action!="stop" else None
            return {"role":"A4","action":action,"view":decision,"message":msg,
                    "sha256":digest(msg) if msg else None,"decision_origin":contract["mode"],
                    **({"model_decision":model_record} if model_choose else {})}
        if stage=="A3_followup":
            feedback=outputs["A4_feedback"]
            if feedback["action"]=="stop":
                return {"status":"not_selected","tool_executions":0}
            plan=outputs["A2_plan"]
            first=outputs["A3_first"]
            checked_result(first,plan["message"])
            allowed=feedback_view(plan["message"]["task"],first,tasks)
            require(allowed==feedback["view"] and feedback["action"] in {t["id"] for t in allowed["allowed"]})
            msg=task_message(ids[feedback["action"]],source.commit,"A4",first["sha256"])
            require(msg==feedback["message"] and digest(msg)==feedback["sha256"])
            return run_worker(msg,source,workers[msg["task"]["tool"]])
        if stage=="A4_final":
            refs=set()
            tools=[]
            for result_key,message_key in (("A3_first","A2_plan"),("A3_followup","A4_feedback")):
                item=outputs[result_key]
                if item["status"]=="not_selected":
                    continue
                response=checked_result(item,outputs[message_key]["message"])
                refs.update(response["result"]["citation_ids"])
                tools.append(response["tool"])
            require(len(tools)==len(set(tools))<=2)
            model_records=[outputs[k].get("model_decision") for k in ("A2_plan","A4_feedback")]
            model_records=[r for r in model_records if r is not None]
            return {"role":"A4","status":"insufficient_evidence","review_required":True,
                    "tool_executions":len(tools),"tools":tools,"citation_ids":sorted(refs),
                    "question":"human_assess_origin_query_semantics_and_runtime_binding",
                    "model_invocations":len(model_records),
                    **({"local_model_tokens":sum(r["prompt_tokens"]+r["completion_tokens"] for r in model_records)} if model_choose else {})}
        raise ValueError("Unknown stage")
    return advance(database,contract,execute,stages=STAGES)
