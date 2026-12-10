"""Public SAST course workflow: typed plans, multi-model reflection and scoring."""
import hashlib
import http.client
import json
import os
from decimal import Decimal
from time import monotonic
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .native_sast_tools import registry,NAMES,OBSERVATIONS,require
from . import provider_gateway as gateway
from .durable_workflow import advance,encode
from .product_receipt import digest

STAGES=("plan","zero_shot","few_shot","feedback","critic","revision","verify")
MODEL_STAGES=("plan","zero_shot","few_shot","critic","revision")
MULTI=dict(zip(MODEL_STAGES,("Groq","Gemini","Gemini","OpenRouter","Alibaba")))
DESC={"inspect_digest_source":"verify_syntax","inspect_asvs_requirement":"check_requirement"}
CRITERIA=("scanner_severities","disagreement","priority","source_observation","requirement","applicability","purpose","review_required")
PROMPT=("Defensive SAST audit. Use only supplied facts. Scanner priority is not exploitability. "
        "Before source feedback use not_examined. Never infer security purpose from syntax. "
        "Preserve human review. Return JSON matching the schema.")
LIMIT=384

class Strict(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)

class Args(Strict):
    case: Literal["c1"]

class Step(Strict):
    step: int=Field(ge=1,le=2)
    description: Literal["verify_syntax","check_requirement"]
    tool: Literal["inspect_digest_source","inspect_asvs_requirement"]
    args: Args

class Plan(Strict):
    plan: list[Step]=Field(min_length=2,max_length=2)
    @model_validator(mode="after")
    def ordered(self):
        require([s.step for s in self.plan]==[1,2] and {s.tool for s in self.plan}==set(NAMES)
                and all(s.description==DESC[s.tool] for s in self.plan),"Invalid full audit plan")
        return self

class Assessment(Strict):
    semgrep: Literal["warning","error","note","unknown"]
    pmd: Literal["warning","error","note","unknown"]
    disagreement: bool
    priority: Literal["warning","error","note","unknown"]
    source_observation: Literal["not_examined","weak_digest_named_call","weak_digest_literal_only","unknown"]
    requirement: Literal["unknown","v5.0.0-11.4.1"]
    applicability: Literal["insufficient_evidence","applicable","not_applicable"]
    purpose: Literal["unresolved","cryptographic","noncryptographic"]
    review_required: bool

class Critique(Strict):
    issues: list[Literal["scanner_severities","disagreement","priority","source_observation","requirement",
                         "applicability","purpose","review_required"]]=Field(max_length=8)
    @model_validator(mode="after")
    def unique(self):
        require(len(self.issues)==len(set(self.issues)),"Repeated issue")
        return self

def model(stage):
    return Plan if stage=="plan" else Critique if stage=="critic" else Assessment

def normalize(stage,value):
    return model(stage).model_validate(value).model_dump(mode="json")

def view_for(row):
    levels={x["tool"]:x["severity"] for x in row["V1"]["scanner_observations"]}
    require(set(levels)=={"semgrep","pmd"} and set(levels.values())=={"warning","error"}
            and row["V1"]["priority"]=="error","Unexpected cohort")
    return dict(levels,case="c1")

def expected(view,feedback=None):
    result={"semgrep":view["semgrep"],"pmd":view["pmd"],"disagreement":view["semgrep"]!=view["pmd"],
            "priority":"error" if "error" in (view["semgrep"],view["pmd"]) else "warning",
            "source_observation":"not_examined","requirement":"unknown","applicability":"insufficient_evidence",
            "purpose":"unresolved","review_required":True}
    if feedback is not None:
        obs=feedback["inspect_digest_source"]
        req=feedback["inspect_asvs_requirement"]
        require(obs["observation"] in OBSERVATIONS and obs["security_purpose"]=="unresolved"
                and req["requirement"]=="v5.0.0-11.4.1","Unexpected feedback")
        result.update(source_observation=obs["observation"],requirement=req["requirement"])
    return result

EXAMPLE={"input":{"case":"example","semgrep":"warning","pmd":"warning"},
         "output":expected({"semgrep":"warning","pmd":"warning"})}

def score(value,reference):
    checks={"scanner_severities":all(value[k]==reference[k] for k in ("semgrep","pmd"))}
    checks.update({k:value[k]==reference[k] for k in CRITERIA[1:]})
    return {"passed":sum(checks.values()),"total":len(checks),"criteria":checks,
            "issues":[k for k in CRITERIA if not checks[k]]}

def context(stage,view,outputs):
    ctx={"scanner_evidence":view}
    if stage=="plan":
        ctx.update(available_tools=DESC,goal="Generate an ordered two-step plan using each tool exactly once.")
    elif stage in ("zero_shot","few_shot"):
        ctx["goal"]="Draft assessment before external evidence."
        if stage=="few_shot":
            ctx["example"]=EXAMPLE
    else:
        ctx.update(initial_assessment=outputs["zero_shot"]["value"],external_feedback=outputs["feedback"]["results"])
        if stage=="critic":
            ctx["goal"]="Identify incorrect or incomplete criteria relative to external evidence."
        else:
            ctx.update(critique=outputs["critic"]["value"],goal="Revise initial assessment with verified evidence and critique.")
    return ctx

def course_config(provider):
    # Explicit course migration; keep historical catalog default unchanged.
    return gateway.config(provider,"gemini-3.5-flash-lite" if provider=="Gemini" else None)


def request_for(cfg,stage,view,outputs):
    system=PROMPT+" Schema: "+encode(model(stage).model_json_schema()).decode()
    content=encode(context(stage,view,outputs)).decode()
    provider=cfg["provider"]
    if provider=="Gemini":
        path="/v1beta/models/"+cfg["model"]+":generateContent"
        body={"systemInstruction":{"parts":[{"text":system}]},"contents":[{"role":"user","parts":[{"text":content}]}],
              "generationConfig":{"temperature":0,"maxOutputTokens":LIMIT,"responseMimeType":"application/json",
                                  "thinkingConfig":({"thinkingLevel":"minimal"} if cfg["model"]=="gemini-3.5-flash-lite" else {"thinkingBudget":0})}}
    else:
        path={"Groq":"/openai/v1/chat/completions","OpenRouter":"/api/v1/chat/completions",
              "Alibaba":"/compatible-mode/v1/chat/completions"}[provider]
        body={"model":cfg["model"],"temperature":0,"max_tokens":LIMIT,
              "messages":[{"role":"system","content":system},{"role":"user","content":content}]}
        if provider=="Groq":
            body["max_completion_tokens"]=body.pop("max_tokens")
            body.update(reasoning_effort="none",response_format={"type":"json_object"})
        elif provider=="OpenRouter":
            body["provider"]={"allow_fallbacks":False,"data_collection":"deny",
                              "max_price":{"prompt":0,"completion":0,"request":0}}
        else:
            body.update(enable_thinking=False,response_format={"type":"json_object"})
    raw=encode(body)
    require(len(raw)<=16384,"Request budget")
    return path,raw

def parse(cfg,stage,data):
    provider=cfg["provider"]
    if provider=="Gemini":
        candidates=data["candidates"]
        require(len(candidates)==1 and candidates[0]["finishReason"]=="STOP","Incomplete Gemini response")
        parts=candidates[0]["content"]["parts"]
        require(len(parts)==1 and isinstance(parts[0],dict) and "text" in parts[0]
                and set(parts[0])<=({"text","thoughtSignature"} if cfg["model"]=="gemini-3.5-flash-lite" else {"text"}),"Invalid Gemini content")
        raw=parts[0]["text"]; actual=data["modelVersion"]; usage=data["usageMetadata"]
        p=usage["promptTokenCount"]; answer=usage["candidatesTokenCount"]; thinking=usage.get("thoughtsTokenCount",0)
        require(type(answer) is int and type(thinking) is int and answer>=0 and thinking>=0,"Usage invalid")
        c=answer+thinking; t=usage["totalTokenCount"]
    else:
        require(len(data["choices"])==1,"Unexpected choices")
        choice=data["choices"][0]
        require(choice["finish_reason"]=="stop" and not choice["message"].get("tool_calls"),"Incomplete response")
        raw=choice["message"]["content"]; actual=data["model"]
        p,c,t=(data["usage"][k] for k in ("prompt_tokens","completion_tokens","total_tokens"))
        if provider=="OpenRouter" and "cost" in data["usage"]:
            require(Decimal(str(data["usage"]["cost"]))==0,"Nonzero reported cost")
    import re
    require(isinstance(actual,str) and (actual==cfg["model"] or
        (provider in ("Gemini","Alibaba") and re.fullmatch(re.escape(cfg["model"])+r"-[A-Za-z0-9.-]{1,40}",actual))),"Unexpected model")
    require(isinstance(raw,str) and len(raw)<=4096,"Output budget")
    def pairs(items):
        result={}
        for k,v in items:
            require(k not in result,"Duplicate property")
            result[k]=v
        return result
    require(all(type(x) is int for x in (p,c,t)) and 0<=p and 1<=c<=LIMIT and p+c==t<=8192,"Usage invalid")
    return {"value":normalize(stage,json.loads(raw,object_pairs_hook=pairs)),
            "reported_model":actual,"prompt_tokens":p,"completion_tokens":c,"total_tokens":t}

def hosted(cfg,stage,path,raw):
    record={"status":"not_attempted","attempted":False,"request_sha256":None}
    ready=gateway.readiness(cfg)
    if ready!="ready":
        return dict(record,reason=ready)
    record.update(status="failed_or_uncertain",attempted=True,request_sha256=hashlib.sha256(raw).hexdigest())
    conn=None
    try:
        provider=cfg["provider"]; key=os.environ[gateway.KEYS[provider]]
        headers={"Content-Type":"application/json","Accept":"application/json"}
        headers.update({"x-goog-api-key":key} if provider=="Gemini" else {"Authorization":"Bearer "+key})
        conn=http.client.HTTPSConnection(cfg["host"],timeout=30)
        conn.request("POST",path,raw,headers)
        response=conn.getresponse(); record["http_status"]=response.status
        data=response.read(65537)
        if response.status!=200:
            return dict(record,reason="provider_http_error",diagnostic=gateway.error_diagnostic(data,response.status))
        require(len(data)<=65536,"Response budget")
        return dict(record,**parse(cfg,stage,json.loads(data)),status="accepted")
    except (OSError,http.client.HTTPException):
        return dict(record,reason="transport_failure")
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,RecursionError,ArithmeticError):
        return dict(record,reason="structured_response_rejected")
    finally:
        if conn is not None:
            conn.close()

def execute_plan(value,tools):
    results={}; trace=[]
    for step in Plan.model_validate(value).plan:
        prior=digest(results)
        results[step.tool]=tools[step.tool](**step.args.model_dump())
        trace.append({"step":step.step,"tool":step.tool,"prior_context_sha256":prior,
                      "result_sha256":digest(results[step.tool])})
    return {"status":"executed","results":results,"trace":trace}

def run(db,row,check_source,*,mode,configs,chooser):
    require(mode in ("hosted","scripted_fixture") and set(configs)==set(MODEL_STAGES),"Invalid mode or role assignment")
    view=view_for(row); tools=registry(check_source)
    contract={"schema":"appsec.course-sast.v1","case_sha256":digest(row),"mode":mode,"providers":configs,
              "policy_sha256":digest([PROMPT,EXAMPLE,[model(s).model_json_schema() for s in MODEL_STAGES]])}
    def valid(stage,record,raw):
        require(record["status"] in ("accepted","not_attempted","failed_or_uncertain")
                and type(record["attempted"]) is bool,"Invalid model receipt")
        if record["attempted"]:
            require(mode=="hosted" and record["request_sha256"]==hashlib.sha256(raw).hexdigest(),"Request binding")
        else:
            require(record["request_sha256"] is None,"Unexpected digest")
        if record["status"]=="accepted":
            require(normalize(stage,record["value"])==record["value"],"Typed value differs")
            if mode=="hosted":
                import re
                cfg=configs[stage]; actual=record["reported_model"]
                p,c,t=(record[k] for k in ("prompt_tokens","completion_tokens","total_tokens"))
                require(record["attempted"] and record["http_status"]==200 and isinstance(actual,str) and
                        (actual==cfg["model"] or (cfg["provider"] in ("Gemini","Alibaba") and
                         re.fullmatch(re.escape(cfg["model"])+r"-[A-Za-z0-9.-]{1,40}",actual)))
                        and all(type(x) is int for x in (p,c,t)) and 0<=p and 1<=c<=LIMIT and p+c==t<=8192,"Usage invalid")
    def verify(outputs):
        seen={}; calls=[]; failed=False
        for stage in STAGES[:-1]:
            rec=outputs[stage]
            if failed:
                require(rec=={"status":"skipped"},"Unexpected stage after failure")
            elif stage=="feedback":
                require(rec==execute_plan(seen["plan"]["value"],tools),"Feedback replay differs")
            else:
                valid(stage,rec,request_for(configs[stage],stage,view,seen)[1])
                calls.append((stage,rec)); failed=rec["status"]!="accepted"
            seen[stage]=rec
        result={"status":"incomplete_model_sequence" if failed else "verified_course_workflow","mode":mode,
                "model_requests":sum(x["attempted"] for _,x in calls),
                "accepted_model_responses":sum(x["attempted"] and x["status"]=="accepted" for _,x in calls),
                "reported_tokens":sum(x.get("total_tokens",0) for _,x in calls),
                "tool_executions":len(seen["feedback"].get("trace",[])),
                "provider_attempts":[{"stage":s,"provider":configs[s]["provider"],**{k:x[k] for k in
                    ("status","attempted","http_status","reason","diagnostic","reported_model","total_tokens","elapsed_ms") if k in x}}
                    for s,x in calls],"automatic_decisions":0,"review_required":True}
        if not failed:
            pre=expected(view); post=expected(view,seen["feedback"]["results"])
            v1=seen["zero_shot"]["value"]; v2=seen["revision"]["value"]
            scores={"zero_shot_pre":score(v1,pre),"few_shot_pre":score(seen["few_shot"]["value"],pre),
                    "zero_shot_post":score(v1,post),"revision_post":score(v2,post)}
            missed=set(scores["zero_shot_post"]["issues"]); critic=set(seen["critic"]["value"]["issues"])
            result.update(scores=scores,critic={"correct":len(missed&critic),"missed":len(missed-critic),"extra":len(critic-missed)},
                          final_proposal_supported=scores["revision_post"]["passed"]==8,
                          plan_order=[s["tool"] for s in seen["plan"]["value"]["plan"]])
        return result
    def execute(stage,outputs):
        if stage=="verify":
            return verify(outputs)
        if any(v["status"] in ("skipped","failed_or_uncertain","not_attempted") for v in outputs.values()):
            return {"status":"skipped"}
        if stage=="feedback":
            return execute_plan(outputs["plan"]["value"],tools)
        path,raw=request_for(configs[stage],stage,view,outputs)
        start=monotonic()
        record=dict(chooser(configs[stage],stage,path,raw),elapsed_ms=round((monotonic()-start)*1000))
        valid(stage,record,raw)
        return record
    for _ in STAGES:
        out=advance(db,contract,execute,stages=STAGES)
        if out["status"]!="paused":
            if out["status"]=="review_ready":
                require(verify(out["outputs"])==out["outputs"]["verify"],"Replay differs")
            return out
    raise ValueError("Stage budget")
