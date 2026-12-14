"""Four explicitly selected providers for bounded public catalog follow-up.

No automatic retries, fallback, raw source, free text, arbitrary URLs or tools.
The caller must reserve a durable workflow stage before choose().
"""
import http.client
import json
import os
import re
from decimal import Decimal, InvalidOperation
from .durable_workflow import encode,digest

PROVIDERS=("Groq","OpenRouter","Gemini","Alibaba")
DEFAULTS={"Groq":"qwen/qwen3.8-27b","OpenRouter":"google/gemma-4-26b-a4b-it:free",
          "Gemini":"gemini-2.5-flash-lite","Alibaba":"qwen3.6-flash"}
KEYS={"Groq":"GROQ_API_KEY","OpenRouter":"OPENROUTER_API_KEY",
      "Gemini":"GEMINI_API_KEY","Alibaba":"DASHSCOPE_API_KEY"}
CONFIRM={"Groq":"APPSEC_GROQ_FREE_CONFIRMED","Gemini":"APPSEC_GEMINI_FREE_CONFIRMED",
         "Alibaba":"APPSEC_ALIBABA_FREE_ONLY_CONFIRMED"}
KINDS=("osv","certfr","attack_patterns")
ID_PATTERNS={"osv":r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}",
             "certfr":r"(?:CERTFR|CERTA)-20[0-9]{2}-(?:AVI|ALE)-[0-9]{2,4}",
             "attack_patterns":r"CAPEC-[1-9][0-9]{0,7}"}
PROMPT=("Choose one follow-up evidence lookup from this public security catalog menu. "
        "osv retrieves package advisory details; certfr retrieves French security publications; "
        "attack_patterns retrieves weakness context. Prefer a relevant lookup over stop when available. "
        "next_page means unread related records; prefer it to repeat_exact when available. "
        "This is not a vulnerability verdict. Return only JSON {\"action\":\"t1\"} with an available task id, or stop.")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def config(provider,model=None,*,settings=None):
    settings = os.environ if settings is None else settings
    require(provider in PROVIDERS,"Unknown provider")
    model=model or DEFAULTS[provider]
    if provider=="OpenRouter":
        require(isinstance(model,str) and re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+:free",model),"Explicit free model required")
    elif provider=="Gemini":
        require(model in (DEFAULTS[provider],"gemini-3.5-flash-lite"),"Model outside validated adapter scope")
    else:
        require(model==DEFAULTS[provider],"Model outside validated adapter scope")
    host={"Groq":"api.groq.com","OpenRouter":"openrouter.ai","Gemini":"generativelanguage.googleapis.com"}.get(provider)
    if provider=="Alibaba":
        workspace=settings.get("APPSEC_ALIBABA_WORKSPACE_ID","")
        require(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",workspace),"Alibaba workspace required")
        host=workspace+".ap-southeast-1.maas.aliyuncs.com"
    return {"provider":provider,"model":model,"host":host,"policy":"one_public_catalog_choice_v2"}


def readiness(cfg,*,settings=None):
    settings = os.environ if settings is None else settings
    provider=cfg["provider"]
    if config(provider,cfg["model"],settings=settings)!=cfg:
        return "configuration_changed"
    if settings.get("APPSEC_HOSTED_OPT_IN")!="yes" or settings.get("APPSEC_PUBLIC_BENCHMARK_CONSENT")!="yes":
        return "hosted_not_enabled"
    if not re.fullmatch(r"[!-~]{1,4096}",settings.get(KEYS[provider],"")):
        return "key_missing_or_invalid"
    if provider in CONFIRM and settings.get(CONFIRM[provider])!="yes":
        return "free_only_account_control_unconfirmed"
    return "ready"


def tasks_for(events):
    # Only explicit related-record identities. No model-supplied search text.
    # Round-robin across source kinds so a large OSV result cannot crowd out CERT-FR.
    groups={k:[] for k in KINDS}
    pages=[]
    seen=set()
    for event in events:
        kind=event["tool"].removeprefix("catalog.")
        if kind not in groups or not event["relation"]:
            continue
        # A3 reads the first three rows. If more exist, offer the next page
        # before repeating exact lookups. The model never controls the offset.
        target=event.get("id")
        offset=len(event["records"])
        total=event.get("total",0)
        pattern=r"CWE-[1-9][0-9]{0,7}" if kind=="attack_patterns" else r"CVE-[0-9]{4}-[0-9]{4,}"
        if (event.get("truncated") is True and type(total) is int and 0<offset<total and
                isinstance(target,str) and re.fullmatch(pattern,target) and (kind,target,"page") not in seen):
            seen.add((kind,target,"page"))
            pages.append({"kind":kind,"id":target,"offset":offset,
                          "operation":"next_page","parent_receipt":event["receipt_id"]})
        for row in event["records"]:
            ident=row["id"]
            if not re.fullmatch(ID_PATTERNS[kind],ident) or (kind,ident) in seen:
                continue
            seen.add((kind,ident))
            groups[kind].append({"kind":kind,"id":ident,"operation":"repeat_exact","parent_receipt":event["receipt_id"]})
    tasks=[]
    # Only offer new-page tasks when they exist. Otherwise retain exact
    # confirmation as an explicit fallback, not a claim of new evidence.
    if pages:
        for t in pages[:8]:
            tasks.append(dict(t,action="t"+str(len(tasks)+1)))
        return tasks
    while len(tasks)<8 and any(groups.values()):
        for kind in KINDS:
            if groups[kind] and len(tasks)<8:
                tasks.append(dict(groups[kind].pop(0),action="t"+str(len(tasks)+1)))
    return tasks


def menu_for(tasks):
    require(isinstance(tasks,list) and 1<=len(tasks)<=8,"Invalid task count")
    menu=[]
    for i,t in enumerate(tasks,1):
        require(t["action"]=="t"+str(i) and t["kind"] in KINDS,"Invalid task")
        operation=t.get("operation","repeat_exact")
        require(operation in ("next_page","repeat_exact"),"Invalid operation")
        menu.append({"action":t["action"],"kind":t["kind"],"operation":operation})
    return menu


def request_for(cfg,menu):
    require(1<=len(menu)<=8 and all(set(r)=={"action","kind","operation"} and r["action"]=="t"+str(i)
            and r["kind"] in KINDS and r["operation"] in ("next_page","repeat_exact") for i,r in enumerate(menu,1)),"Invalid public menu")
    provider,model=cfg["provider"],cfg["model"]
    content=encode({"tasks":menu}).decode()
    if provider=="Gemini":
        path="/v1beta/models/"+model+":generateContent"
        body={"systemInstruction":{"parts":[{"text":PROMPT}]},"contents":[{"role":"user","parts":[{"text":content}]}],
              "generationConfig":{"temperature":0,"maxOutputTokens":50,"responseMimeType":"application/json",
                                  "thinkingConfig":({"thinkingLevel":"minimal"} if model=="gemini-3.5-flash-lite" else {"thinkingBudget":0})}}
    else:
        path={"Groq":"/openai/v1/chat/completions","OpenRouter":"/api/v1/chat/completions",
              "Alibaba":"/compatible-mode/v1/chat/completions"}[provider]
        body={"model":model,"temperature":0,"max_tokens":50,
              "messages":[{"role":"system","content":PROMPT},{"role":"user","content":content}]}
        if provider=="Groq":
            body["max_completion_tokens"]=body.pop("max_tokens")
            body.update(reasoning_effort="none",response_format={"type":"json_object"})
        elif provider=="OpenRouter":
            body["provider"]={"allow_fallbacks":False,"data_collection":"deny",
                              "max_price":{"prompt":0,"completion":0,"request":0}}
        else:
            body["enable_thinking"]=False
            body["response_format"]={"type":"json_object"}
    require(len(encode(body))<=2048,"Request exceeds budget")
    return path,body


def parse(cfg,data,allowed):
    provider,model=cfg["provider"],cfg["model"]
    if provider=="Gemini":
        candidates=data["candidates"]
        require(len(candidates)==1 and candidates[0]["finishReason"]=="STOP","Unfinished response")
        parts=candidates[0]["content"]["parts"]
        allowed_fields = {"text", "thoughtSignature"} if model == "gemini-3.5-flash-lite" else {"text"}
        require(len(parts)==1 and isinstance(parts[0],dict) and "text" in parts[0]
                and set(parts[0])<=allowed_fields,"Invalid Gemini response")
        content=parts[0]["text"]
        usage=data["usageMetadata"]
        prompt=usage["promptTokenCount"]
        answer=usage["candidatesTokenCount"]
        thinking=usage.get("thoughtsTokenCount",0)
        require(type(answer) is int and type(thinking) is int and answer>=0 and thinking>=0,"Invalid usage")
        completion=answer+thinking
        total=usage["totalTokenCount"]
        actual=data["modelVersion"]
    else:
        choices=data["choices"]
        require(len(choices)==1 and choices[0]["finish_reason"]=="stop","Unfinished response")
        content=choices[0]["message"]["content"]
        usage=data["usage"]
        prompt,completion,total=usage["prompt_tokens"],usage["completion_tokens"],usage["total_tokens"]
        actual=data["model"]
        if provider=="OpenRouter" and "cost" in usage:
            require(Decimal(str(usage["cost"]))==0,"Nonzero reported cost")
    require(isinstance(actual,str) and (actual==model or (provider in ("Alibaba","Gemini") and
            re.fullmatch(re.escape(model)+r"-[A-Za-z0-9.-]{1,40}",actual))),"Unexpected model")
    require(type(prompt) is int and type(completion) is int and type(total) is int and
            0<=prompt and 1<=completion<=50 and prompt+completion==total<=4096,"Unverified usage")
    decision=json.loads(content)
    require(isinstance(decision,dict) and set(decision)=={"action"} and decision["action"] in allowed,"Invalid action")
    return {"action":decision["action"],"reported_model":actual,"prompt_tokens":prompt,
            "completion_tokens":completion,"total_tokens":total}



# Never retain provider error messages, which may echo credentials or input.
# Only known public error codes and fixed classifications leave this function.
KNOWN_ERRORS={
    "AllocationQuota.FreeTierOnly":"free_quota_exhausted_or_unavailable",
    "access_denied":"access_denied",
    "ModelNotFound":"model_not_found",
    "InvalidApiKey":"authentication_rejected",
    "Arrearage":"account_arrears",
    "NOT_FOUND":"not_found",
    "PERMISSION_DENIED":"permission_denied",
    "RESOURCE_EXHAUSTED":"quota_or_rate_limit",
    "INVALID_ARGUMENT":"invalid_argument",
    "FAILED_PRECONDITION":"failed_precondition",
    "UNAUTHENTICATED":"authentication_rejected",
    "rate_limit_exceeded":"quota_or_rate_limit",
    "model_not_found":"model_not_found",
}


def error_diagnostic(raw,status):
    if not isinstance(raw,bytes) or len(raw)>65536:
        return {"category":"error_body_unavailable"}
    try:
        doc=json.loads(raw)
        error=doc.get("error",doc)
        if not isinstance(error,dict):
            return {"category":"unrecognized_error"}
        for value in (error.get("status"),error.get("code"),error.get("type")):
            if isinstance(value,str) and value in KNOWN_ERRORS:
                return {"category":KNOWN_ERRORS[value],"known_code":value}
        message=error.get("message","")
        if isinstance(message,str):
            m=message.casefold()
            if "no endpoints found" in m or "no endpoints available" in m:
                return {"category":"no_matching_endpoint_reported"}
            if "not supported for generatecontent" in m:
                return {"category":"generation_method_not_supported_reported"}
        return {"category":"unrecognized_error","http_status":status}
    except (ValueError,TypeError,AttributeError,RecursionError):
        return {"category":"non_json_or_invalid_error"}


def choose(cfg,tasks,*,settings=None):
    """Called once within reserved stage; a failed attempt never falls back."""
    receipt={"provider":cfg["provider"],"model":cfg["model"],"status":"not_attempted",
             "attempted":False,"action":None,"request_sha256":None}
    if not tasks:
        return dict(receipt,reason="no_followup_tasks")
    settings = os.environ if settings is None else settings
    reason=readiness(cfg,settings=settings)
    if reason!="ready":
        return dict(receipt,reason=reason)
    menu=menu_for(tasks)
    path,body=request_for(cfg,menu)
    raw=encode(body)
    receipt.update(request_sha256=digest(raw),menu=menu,attempted=True,status="failed_or_uncertain")
    provider=cfg["provider"]
    key=settings[KEYS[provider]]
    headers={"Content-Type":"application/json","Accept":"application/json"}
    if provider=="Gemini":
        headers["x-goog-api-key"]=key
    else:
        headers["Authorization"]="Bearer "+key
    conn=None
    try:
        conn=http.client.HTTPSConnection(cfg["host"],timeout=30)
        conn.request("POST",path,raw,headers)
        response=conn.getresponse()
        receipt["http_status"]=response.status
        if response.status!=200:
            try:
                diagnostic=error_diagnostic(response.read(65537),response.status)
            except (OSError,http.client.HTTPException):
                diagnostic={"category":"error_body_unavailable"}
            return dict(receipt,reason="provider_http_error",diagnostic=diagnostic)
        payload=response.read(65537)
        require(len(payload)<=65536,"Response too large")
        decision=parse(cfg,json.loads(payload),{r["action"] for r in menu}|{"stop"})
        return dict(receipt,**decision,status="accepted")
    except (OSError,http.client.HTTPException,ValueError,KeyError,TypeError,IndexError,
            AttributeError,RecursionError,InvalidOperation):
        return dict(receipt,reason="transport_or_response_invalid")
    finally:
        if conn is not None:
            conn.close()


def followup(cfg,events,catalog,snapshot):
    tasks=tasks_for(events)
    receipt=choose(cfg,tasks)
    result={"schema":"appsec.catalog-followup.v1","decision":receipt,"lookup":None,
            "lookup_status":"not_requested",
            "review_required":True,"applicability":"not_assessed"}
    action=receipt["action"]
    if receipt["status"]=="accepted" and action!="stop":
        task=next(t for t in tasks if t["action"]==action)
        # Local execution, not a provider tool call; exact public identifier.
        if task["operation"]=="next_page":
            q=catalog.related(task["kind"],task["id"],limit=3,offset=task["offset"])
        else:
            q=catalog.query(task["kind"],exact=task["id"],limit=3)
        require(q["snapshot"]==snapshot,"Catalog snapshot changed")
        lookup={"kind":task["kind"],"id":task["id"],"operation":task["operation"],
                "offset":task.get("offset",0),"parent_receipt":task["parent_receipt"],
                "status":q["status"],"total":q["total"],
                "records":[{"id":r["id"],"source":r["source"],"record_sha256":digest(encode(r))} for r in q["items"]]}
        existing={(r["id"],r["source"],r["record_sha256"]) for e in events for r in e["records"]}
        lookup["additional_record_count"]=sum((r["id"],r["source"],r["record_sha256"]) not in existing for r in lookup["records"])
        lookup["receipt_id"]=digest(encode(lookup))
        result["lookup"]=lookup
        result["lookup_status"]="completed"
    return result
