"""Native function calling over one admitted public SAST case.

Model chooses a typed function; the host validates and executes locally.
Only anonymous fixed-vocabulary evidence crosses the provider boundary.
No source text, credentials, paths, hashes, or free-form queries are sent.
"""
import hashlib
import http.client
import inspect
import json
import os
import re
from collections import Counter

from . import provider_gateway as gateway
from .durable_workflow import advance,encode
from .product_receipt import digest

SCHEMA="appsec.native-sast-tools.v1"
STAGES=("A3_model_1","A3_tool_1","A3_model_2","A3_tool_2","A4_model_3","A4_verify")
NAMES=("inspect_digest_source","inspect_asvs_requirement")
OBSERVATIONS=("weak_digest_named_call","weak_digest_literal_only")
PROMPT=("Investigate one public SAST case. Two scanners disagree in severity: warning and error. "
        "The source observation and ASVS applicability are separate questions. "
        "Use inspect_digest_source to verify syntax, and inspect_asvs_requirement to learn the conditional requirement. "
        "Each tool may be used once, with case='c1'. Use the returned evidence before deciding. "
        "Never infer cryptographic purpose or exploitability from syntax. When done, "
        "reply with exactly review_required. Do not output explanations.")
MAX_TURNS=3

def require(ok,message):
    if not ok:
        raise ValueError(message)

def strict_json(text):
    require(isinstance(text,str) and len(text)<=512,"Invalid JSON arguments")
    def pairs(items):
        out={}
        for k,v in items:
            require(k not in out,"Duplicate argument")
            out[k]=v
        return out
    return json.loads(text,object_pairs_hook=pairs)

def registry(check_source):
    def inspect_digest_source(case: str) -> dict:
        """Check immutable Java source syntax at the admitted digest observation; not security purpose."""
        require(case=="c1","Unknown case")
        signal=check_source()
        require(signal["status"]=="syntactic_observation" and len(signal["observations"])==1
                and signal["observations"][0] in OBSERVATIONS and bool(signal["citations"]),
                "Unverified source feedback")
        return {"status":"syntactic_observation","observation":signal["observations"][0],
                "citation_count":len(signal["citations"]),"security_purpose":"unresolved"}
    def inspect_asvs_requirement(case: str) -> dict:
        """Return the conditional ASVS cryptographic hashing requirement; not a compliance verdict."""
        require(case=="c1","Unknown case")
        return {"requirement":"v5.0.0-11.4.1","condition":"cryptographic_security_property",
                "applicability":"insufficient_evidence","review_required":True}
    return {f.__name__:f for f in (inspect_digest_source,inspect_asvs_requirement)}

def schemas(tools):
    require(tuple(tools)==NAMES,"Unexpected tool registry")
    result=[]
    for name,fn in tools.items():
        sig=inspect.signature(fn)
        require(list(sig.parameters)==["case"] and sig.parameters["case"].annotation is str
                and sig.return_annotation is dict and bool(inspect.getdoc(fn)),"Unexpected tool signature")
        result.append({"type":"function","function":{"name":name,"description":inspect.getdoc(fn),
                       "parameters":{"type":"object","properties":{"case":{"type":"string","enum":["c1"]}},
                                     "required":["case"],"additionalProperties":False}}})
    return result

def validate_call(call,used,ids):
    require(isinstance(call,dict) and set(call)=={"id","type","function"}
            and call["type"]=="function" and isinstance(call["id"],str)
            and re.fullmatch(r"[A-Za-z0-9_-]{1,80}",call["id"]) is not None
            and call["id"] not in ids,"Invalid call identity")
    fn=call["function"]
    require(isinstance(fn,dict) and set(fn)=={"name","arguments"} and fn["name"] in NAMES
            and fn["name"] not in used,"Unknown or repeated tool")
    require(strict_json(fn["arguments"])=={"case":"c1"},"Unauthorized arguments")
    return {"id":call["id"],"type":"function",
            "function":{"name":fn["name"],"arguments":'{"case":"c1"}'}}

def request_for(cfg,tools,history,turn,require_initial):
    require(cfg==gateway.config("Groq") and 1<=turn<=MAX_TURNS,"Invalid provider or turn")
    require(type(require_initial) is bool and len(history)==2*(turn-1),"History length differs")
    # History is reconstructed exclusively from validated local decisions/results.
    body={"model":cfg["model"],"temperature":0,"max_completion_tokens":128,
          "reasoning_effort":"none","parallel_tool_calls":False,"tools":schemas(tools),
          "tool_choice":"required" if turn==1 and require_initial else "none" if turn==MAX_TURNS else "auto",
          "messages":[{"role":"system","content":PROMPT},
                      {"role":"user","content":"Investigate c1 and preserve uncertainty."}]+history}
    raw=encode(body)
    require(len(raw)<=8192,"Request budget exceeded")
    return raw

def parse_response(cfg,data,used,ids,turn,require_initial):
    require(data["model"]==cfg["model"] and len(data["choices"])==1,"Unexpected model or choices")
    choice=data["choices"][0]; message=choice["message"]; usage=data["usage"]
    prompt,completion,total=(usage[k] for k in ("prompt_tokens","completion_tokens","total_tokens"))
    require(all(type(x) is int for x in (prompt,completion,total)) and 0<=prompt
            and 1<=completion<=128 and prompt+completion==total<=8192,"Invalid usage")
    result={"reported_model":data["model"],"total_tokens":total,
            "prompt_tokens":prompt,"completion_tokens":completion}
    calls=message.get("tool_calls") or []
    if choice["finish_reason"]=="tool_calls":
        require(turn<MAX_TURNS and isinstance(calls,list) and len(calls)==1,"Tool budget or parallel call rejected")
        return dict(result,kind="tool",call=validate_call(calls[0],used,ids))
    require(choice["finish_reason"]=="stop" and not calls and not (turn==1 and require_initial)
            and isinstance(message.get("content"),str) and message["content"].strip()=="review_required",
            "Final response rejected")
    return dict(result,kind="stop",call=None)

def hosted(cfg,raw,used,ids,turn,require_initial):
    result={"status":"not_attempted","attempted":False,"request_sha256":None}
    ready=gateway.readiness(cfg)
    if ready!="ready":
        return dict(result,reason=ready)
    result.update(status="failed_or_uncertain",attempted=True,request_sha256=hashlib.sha256(raw).hexdigest())
    conn=None
    try:
        conn=http.client.HTTPSConnection(cfg["host"],timeout=30)
        conn.request("POST","/openai/v1/chat/completions",raw,
                     {"Content-Type":"application/json","Accept":"application/json",
                      "Authorization":"Bearer "+os.environ[gateway.KEYS["Groq"]]})
        response=conn.getresponse()
        result["http_status"]=response.status
        data=response.read(65537)
        if response.status!=200:
            return dict(result,reason="provider_http_error",diagnostic=gateway.error_diagnostic(data,response.status))
        require(len(data)<=65536,"Response budget exceeded")
        return dict(result,**parse_response(cfg,json.loads(data),used,ids,turn,require_initial),status="accepted")
    except (OSError,http.client.HTTPException):
        return dict(result,reason="transport_failure")
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,RecursionError):
        return dict(result,reason="native_response_rejected")
    finally:
        if conn is not None:
            conn.close()

def run(database,case_binding,check_source,*,chooser,mode,require_initial=False):
    require(mode in ("hosted","scripted_fixture") and type(require_initial) is bool,"Invalid mode")
    require(isinstance(case_binding,str) and re.fullmatch(r"[0-9a-f]{64}",case_binding),"Case binding required")
    cfg=gateway.config("Groq")
    tools=registry(check_source)
    contract={"schema":SCHEMA,"case_binding":case_binding,"mode":mode,"provider":cfg,
              "tools_sha256":digest(schemas(tools)),"max_turns":MAX_TURNS,"require_initial":require_initial,
              "prompt_sha256":digest(PROMPT)}

    def prior(outputs,turn):
        history=[]; used=set(); ids=set()
        for i in range(1,turn):
            m=outputs["A3_model_"+str(i)]; t=outputs["A3_tool_"+str(i)]
            if m["status"]!="accepted" or m["kind"]=="stop":
                require(t=={"status":"skipped"},"Unexpected tool result")
                return history,used,ids,False
            call=validate_call(m["call"],used,ids)
            name=call["function"]["name"]
            require(t["status"]=="executed" and t["call"]==call,"Tool binding differs")
            # Recompute from local evidence, not model text or a saved assertion.
            require(t["result"]==tools[name](case="c1"),"Tool evidence replay differs")
            history.extend([{"role":"assistant","content":None,"tool_calls":[call]},
                            {"role":"tool","tool_call_id":call["id"],"content":encode(t["result"]).decode()}])
            used.add(name); ids.add(call["id"])
        return history,used,ids,True

    def check_decision(m,raw,used,ids,turn):
        require(m["status"] in ("accepted","failed_or_uncertain","not_attempted"),"Invalid model receipt")
        require(type(m["attempted"]) is bool,"Invalid attempt")
        if m["attempted"]:
            require(mode=="hosted" and m["request_sha256"]==hashlib.sha256(raw).hexdigest(),"Request binding differs")
        else:
            require(m["request_sha256"] is None,"Unexpected request digest")
        if m["status"]!="accepted":
            return
        if mode=="hosted":
            require(m["attempted"] and m["http_status"]==200 and m["reported_model"]==cfg["model"]
                    and all(type(m[k]) is int for k in ("prompt_tokens","completion_tokens","total_tokens"))
                    and 0<=m["prompt_tokens"] and 1<=m["completion_tokens"]<=128
                    and m["prompt_tokens"]+m["completion_tokens"]==m["total_tokens"]<=8192,"Unverified hosted usage")
        if m["kind"]=="tool":
            require(turn<MAX_TURNS and validate_call(m["call"],used,ids)==m["call"],"Tool decision differs")
        else:
            require(m["kind"]=="stop" and m["call"] is None and not (turn==1 and require_initial),"Stop not allowed")

    def execute(stage,outputs):
        if stage=="A4_verify":
            counts=Counter(); models=[]
            for turn,key in enumerate(("A3_model_1","A3_model_2","A4_model_3"),1):
                history,used,ids,active=prior(outputs,turn)
                m=outputs[key]
                if not active:
                    require(m=={"status":"skipped"},"Unexpected model decision")
                    continue
                raw=request_for(cfg,tools,history,turn,require_initial)
                check_decision(m,raw,used,ids,turn)
                models.append(m)
                if m["status"]=="accepted" and m["kind"]=="tool":
                    counts[m["call"]["function"]["name"]]+=1
                    prior(outputs,turn+1)
                elif turn<MAX_TURNS:
                    require(outputs["A3_tool_"+str(turn)]=={"status":"skipped"},"Unexpected dispatch")
            return {"mode":mode,"status":"verified_native_loop","model_requests":sum(m["attempted"] for m in models),
                    "accepted_model_responses":sum(m["attempted"] and m["status"]=="accepted" for m in models),
                    "reported_tokens":sum(m.get("total_tokens",0) for m in models),"tool_executions":sum(counts.values()),
                    "tool_counts":dict(counts),"final_stop":bool(models and models[-1]["status"]=="accepted" and models[-1]["kind"]=="stop"),
                    "decision_statuses":[m["status"] for m in models],"review_required":True,"automatic_decisions":0}
        turn=int(stage[-1])
        history,used,ids,active=prior(outputs,turn)
        if stage.startswith(("A3_model","A4_model")):
            if not active:
                return {"status":"skipped"}
            raw=request_for(cfg,tools,history,turn,require_initial)
            m=chooser(cfg,raw,used,ids,turn,require_initial)
            check_decision(m,raw,used,ids,turn)
            return m
        if not active:
            return {"status":"skipped"}
        m=outputs["A3_model_"+str(turn)]
        if m["status"]!="accepted" or m["kind"]=="stop":
            return {"status":"skipped"}
        call=validate_call(m["call"],used,ids)
        return {"status":"executed","call":call,"result":tools[call["function"]["name"]](case="c1")}
    for _ in STAGES:
        output=advance(database,contract,execute,stages=STAGES)
        if output["status"]!="paused":
            if output["status"]=="review_ready":
                require(execute("A4_verify",output["outputs"])==output["outputs"]["A4_verify"],"Stored verification differs")
            return output
    raise ValueError("Workflow stage budget exceeded")
