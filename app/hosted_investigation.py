"""Opt-in hosted A4 planner with two bounded, locally verified investigation rounds.

Only anonymous action labels, fixed tool names, task counts and coarse prior
outcomes cross the provider boundary. No repository, advisory, package, source,
receipt hash, raw model text or arbitrary query is transmitted.
"""
from collections import Counter
import http.client
import json
import os

from . import provider_gateway as gateway
from .dependency_followup import require
from .durable_workflow import advance,encode
from .product_receipt import digest
from .source_followup import menu,source_subjects,read_tasks,verify_read,TOOLS

SCHEMA="appsec.hosted-investigation.v1"
STAGES=("A4_select_first","A3_read_first","A4_select_second","A3_read_second","A4_verify")
TOOL_ORDER=tuple(TOOLS.values())
BATCH=3
PROMPT=("You are reviewing unresolved dependency evidence. Every offered group contains pending evidence checks, "
        "not completed investigations. OSV inspects affected-data projections after malformed range evidence; "
        "NVD checks retained configurations needed before a reviewed product mapping; CVE List checks affected-product summaries. "
        "Choose one useful group using pending_tasks and prior outcomes. A retained projection is not applicability proof. "
        "If selection_required is true, select an offered label; otherwise stop is allowed when no further check is useful. "
        "Return only JSON with action equal to an allowed label.")
PUBLIC_STATES={"projection_observed","source_not_observed","source_budget_deferred"}


def public_menu(plan,previous=None,*,require_initial=False):
    require(type(require_initial) is bool,"Invalid selection policy")
    used=None
    feedback=[]
    if previous and previous.get("message"):
        used=previous["message"]["tool"]
        counts=Counter(row["observation"]["status"] for row in previous["response"]["response"]["results"])
        require(set(counts)<=PUBLIC_STATES,"Unexpected feedback category")
        feedback=[{"status":k,"count":v} for k,v in sorted(counts.items())]
    groups={}
    choices=[]
    for tool in TOOL_ORDER:
        pending=[t for t in plan["tasks"] if t["tool"]==tool]
        tasks=pending[:BATCH]
        if tool==used or not tasks:
            continue
        action="t"+str(len(choices)+1)
        groups[action]=tasks
        choices.append({"action":action,"tool":tool,"available_tasks":len(tasks),"pending_tasks":len(pending)})
    return {"choices":choices,"prior_tool":used,"prior_outcomes":feedback,
            "selection_required":bool(require_initial and previous is None and choices)},groups


def request_for(cfg,view):
    require(cfg==gateway.config("Groq"),"Only configured Groq adapter admitted")
    require(set(view)=={"choices","prior_tool","prior_outcomes","selection_required"}
            and type(view["selection_required"]) is bool
            and (not view["selection_required"] or view["prior_tool"] is None) and
            isinstance(view["choices"],list) and 1<=len(view["choices"])<=3,"Invalid public menu")
    for i,row in enumerate(view["choices"],1):
        require(set(row)=={"action","tool","available_tasks","pending_tasks"} and row["action"]=="t"+str(i)
                and row["tool"] in TOOL_ORDER and type(row["available_tasks"]) is int
                and 1<=row["available_tasks"]<=BATCH and type(row["pending_tasks"]) is int
                and row["available_tasks"]==min(BATCH,row["pending_tasks"]) and row["pending_tasks"]<=20,"Invalid anonymous task")
    require(len({r["tool"] for r in view["choices"]})==len(view["choices"]) and
            (view["prior_tool"] is None or view["prior_tool"] in TOOL_ORDER)
            and view["prior_tool"] not in {r["tool"] for r in view["choices"]},"Invalid prior tool")
    feedback=view["prior_outcomes"]
    require(isinstance(feedback,list) and len(feedback)<=3 and
            all(set(x)=={"status","count"} and x["status"] in PUBLIC_STATES and
                type(x["count"]) is int and 1<=x["count"]<=BATCH for x in feedback)
            and len({x["status"] for x in feedback})==len(feedback)
            and sum(x["count"] for x in feedback)<=BATCH
            and bool(feedback)==(view["prior_tool"] is not None),"Invalid anonymous feedback")
    body={"model":cfg["model"],"temperature":0,"max_completion_tokens":50,
          "reasoning_effort":"none","response_format":{"type":"json_object"},
          "messages":[{"role":"system","content":PROMPT},{"role":"user","content":encode(view).decode()}]}
    raw=encode(body)
    require(len(raw)<=2048,"Hosted planner request budget")
    return raw


def allowed_actions(view):
    return {row["action"] for row in view["choices"]}|(set() if view["selection_required"] else {"stop"})


def choose_hosted(cfg,view):
    """Exactly one attempted request, no retries, no fallback."""
    raw=request_for(cfg,view)
    result={"status":"not_attempted","attempted":False,"action":None,"request_sha256":None}
    reason=gateway.readiness(cfg)
    if reason!="ready":
        return dict(result,reason=reason)
    from hashlib import sha256
    result.update(status="failed_or_uncertain",attempted=True,request_sha256=sha256(raw).hexdigest())
    conn=None
    try:
        conn=http.client.HTTPSConnection(cfg["host"],timeout=30)
        conn.request("POST","/openai/v1/chat/completions",raw,
                     {"Content-Type":"application/json","Accept":"application/json",
                      "Authorization":"Bearer "+os.environ[gateway.KEYS["Groq"]]})
        res=conn.getresponse()
        result["http_status"]=res.status
        if res.status!=200:
            return dict(result,reason="provider_http_error",
                        diagnostic=gateway.error_diagnostic(res.read(65537),res.status))
        payload=res.read(65537)
        require(len(payload)<=65536,"Response budget")
        decision=gateway.parse(cfg,json.loads(payload),allowed_actions(view))
        return dict(result,**decision,status="accepted")
    except (OSError,http.client.HTTPException) as exc:
        return dict(result,reason="transport_or_response_invalid",
                    diagnostic={"category":"transport_error","exception_type":
                                type(exc).__name__ if type(exc).__name__ in
                                ("TimeoutError","SSLError","gaierror","ConnectionRefusedError",
                                 "ConnectionResetError","RemoteDisconnected") else "other_transport_error"})
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,RecursionError) as exc:
        # Do not retain exception messages or response text. Only exact fixed
        # validation messages from our own parser may become classifications.
        categories={"Unfinished response":"unfinished_response",
                    "Unexpected model":"unexpected_model",
                    "Unverified usage":"usage_contract_rejected",
                    "Invalid action":"action_contract_rejected",
                    "Response budget":"response_budget_exceeded"}
        category=categories.get(str(exc),"invalid_response_structure") if type(exc) is ValueError else "invalid_response_structure"
        if isinstance(exc,json.JSONDecodeError):
            category="invalid_json"
        return dict(result,reason="transport_or_response_invalid",diagnostic={"category":category})
    finally:
        if conn is not None:
            conn.close()


def choice(cfg,view,mode,chooser):
    if not view["choices"]:
        return {"status":"not_attempted","attempted":False,"action":None,"request_sha256":None,
                "reason":"no_tasks"}
    if mode=="offline_policy":
        return {"status":"accepted","attempted":False,"action":view["choices"][0]["action"],"request_sha256":None}
    return chooser(cfg,view)


def selected(plan,view,groups,decision,mode,cfg,round_no):
    require(type(decision["attempted"]) is bool and decision["status"] in
            ("accepted","not_attempted","failed_or_uncertain"),"Invalid decision receipt")
    if mode=="offline_policy":
        require(not decision["attempted"] and decision["request_sha256"] is None,"Offline provider attempt")
    elif decision["attempted"]:
        from hashlib import sha256
        require(decision["request_sha256"]==sha256(request_for(cfg,view)).hexdigest(),"Request binding differs")
        if decision["status"]=="accepted":
            require(decision.get("reported_model")==cfg["model"] and
                    all(type(decision.get(k)) is int for k in ("prompt_tokens","completion_tokens","total_tokens"))
                    and 0<=decision["prompt_tokens"] and 1<=decision["completion_tokens"]<=50
                    and decision["prompt_tokens"]+decision["completion_tokens"]==decision["total_tokens"]<=4096,
                    "Hosted usage differs")
    else:
        require(decision["status"]=="not_attempted" and decision["request_sha256"] is None,"Unattempted decision differs")
    if decision["status"]!="accepted":
        require(decision["action"] is None,"Failed decision cannot execute")
        return None
    action=decision["action"]
    require(mode!="hosted" or decision["attempted"],"Hosted acceptance requires a provider attempt")
    require(isinstance(action,str) and action in allowed_actions(view),"Action outside approved menu")
    if action=="stop":
        return None
    tasks=groups[action]
    return {"schema":SCHEMA,"sender":"A4","recipient":"A3","round":round_no,
            "source_plan_sha256":digest(plan),"decision_sha256":digest(decision),"tool":tasks[0]["tool"],
            "tasks":tasks,"deferred_tasks":len(plan["tasks"])-len(tasks),"review_required":True}


def run(database,session,followup,report,envelope,other_report,other_envelope,*,mode,chooser=None,require_initial=False):
    require(mode in ("offline_policy","hosted") and (chooser is not None)==(mode=="hosted"),"Explicit planner mode required")
    require(type(require_initial) is bool and (not require_initial or mode=="hosted"),"Initial selection benchmark requires hosted mode")
    plan=menu(followup,report,envelope,other_report,other_envelope,budget=20)
    require(session.sha256==plan["catalog_sha256"] and
            session.db.execute("SELECT snapshot FROM metadata").fetchone()==(plan["snapshot"],),"Catalog binding differs")
    subjects=source_subjects(report,envelope)
    cfg=gateway.config("Groq")
    contract={"schema":SCHEMA,"mode":mode,"provider":cfg if mode=="hosted" else None,
              "plan_sha256":digest(plan),"rounds":2,"tasks_per_round":BATCH,
              "planner_policy":"pending_evidence_v2","require_initial":require_initial}
    def make_view(previous=None):
        return public_menu(plan,previous,require_initial=require_initial)
    def verify_selection(selection,previous,round_no):
        if round_no==2 and not previous.get("message"):
            require(selection=={"status":"not_selected","reason":"first_round_stopped"},"Unexpected second round")
            return None
        view,groups=make_view(previous)
        require(selection["view"]==view,"Public decision view differs")
        return selected(plan,view,groups,selection["decision"],mode,cfg,round_no)
    def checked_read(selection,item,previous,round_no):
        message=verify_selection(selection,previous,round_no)
        if message is None:
            require(item=={"message":None,"response":None},"Unexpected read")
            return None
        require(item["message"]==message,"Investigation message differs")
        return verify_read(message,item["response"],session.db,subjects)
    def finish(outputs):
        a,b=outputs["A4_select_first"],outputs["A3_read_first"]
        c,d=outputs["A4_select_second"],outputs["A3_read_second"]
        verified=[checked_read(a,b,None,1),checked_read(c,d,b,2)]
        decisions=[x["decision"] for x in (a,c) if "decision" in x]
        counts=Counter()
        for row in verified:
            if row:
                counts.update(row["tool_counts"])
        return {"status":"verified_planner","mode":mode,"model_requests":sum(x["attempted"] for x in decisions),
                "accepted_model_responses":sum(x["attempted"] and x["status"]=="accepted" for x in decisions),
                "reported_tokens":sum(x.get("total_tokens",0) for x in decisions if x["attempted"]),
                "tool_executions":sum(counts.values()),"tool_counts":dict(counts),
                "decision_statuses":[x["status"] for x in decisions],
                "decision_actions":[x["action"] for x in decisions],
                "initial_selection_required":require_initial,
                "automatic_decisions":0,"review_required":True,"production_approved":False}
    def execute(stage,outputs):
        if stage in ("A4_select_first","A4_select_second"):
            second=stage=="A4_select_second"
            previous=outputs["A3_read_first"] if second else None
            if second:
                checked_read(outputs["A4_select_first"],previous,None,1)
                if not previous.get("message"):
                    return {"status":"not_selected","reason":"first_round_stopped"}
            view,groups=make_view(previous)
            decision=choice(cfg,view,mode,chooser)
            selected(plan,view,groups,decision,mode,cfg,2 if second else 1)
            return {"view":view,"decision":decision}
        if stage in ("A3_read_first","A3_read_second"):
            second=stage=="A3_read_second"
            selection=outputs["A4_select_second" if second else "A4_select_first"]
            message=verify_selection(selection,outputs["A3_read_first"] if second else None,2 if second else 1)
            return {"message":message,"response":read_tasks(message,session.db,subjects) if message else None}
        if stage=="A4_verify":
            return finish(outputs)
        raise ValueError("Unknown planner stage")
    for _ in STAGES:
        result=advance(database,contract,execute,stages=STAGES)
        if result["status"]!="paused":
            break
    if result["status"]=="review_ready":
        require(result["outputs"]["A4_verify"]==finish(result["outputs"]),"Planner replay differs")
    return result
