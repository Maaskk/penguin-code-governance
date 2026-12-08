"""Bounded public multi-tool selector. No source, arbitrary tools or fallback."""
import http.client
import json
import os

from .claim_provider import configured_model, ProviderUnavailable, http_reason
from .hosted_budget import GROQ_MODEL, BudgetError, reservation
from .task_delegation import GOALS, TOOLS
from .sql_selection import canonical

FLAGS={"both":"both","sink_only":"sink","taint_only":"taint","neither":"none"}
ORIGINS={"identifier_origin":"id","literal_origin":"literal","unresolved":"unknown"}


def body_for(view, model):
    if model!=GROQ_MODEL or set(view)!={"schema","goal","budget","candidates"} or view["schema"]!="appsec.delegation-view.v1" or view["goal"] not in GOALS or type(view["budget"]) is not int or view["budget"]!=1:
        raise ValueError("Invalid delegation view")
    rows=view["candidates"]
    if not isinstance(rows,list) or not 1<=len(rows)<=8:
        raise ValueError("Invalid candidate count")
    compact=[]
    seen=set()
    for i,r in enumerate(rows,1):
        if set(r)!={"id","case","tool","scanner","collection_origin"} or r["id"]!=f"t{i}" or r["case"] not in ("c1","c2","c3","c4") or r["tool"] not in TOOLS or r["scanner"] not in FLAGS or r["collection_origin"] not in ORIGINS or (r["case"],r["tool"]) in seen:
            raise ValueError("Invalid task")
        seen.add((r["case"],r["tool"]))
        compact.append([r["id"],r["case"],"flow" if r["tool"]==TOOLS[0] else "shape",FLAGS[r["scanner"]],ORIGINS[r["collection_origin"]]])
    prompt=("Choose one public Java SQL evidence task or stop. Rows are [task,case,tool,scanner,origin]. "
            "flow traces a possible collection-to-SQL dependency; shape inspects first argument syntax. "
            "For coverage_gap prefer flow on unflagged identifier-origin cases; for argument_shape prefer shape. "
            "For evidence_gap choose the task likely to reduce uncertainty, not a vulnerability verdict. "
            "Scanner none is not clean; identifier is not proven taint. Return only JSON with action equal to a task id or stop.")
    body={"model":model,"temperature":0,"max_completion_tokens":50,"reasoning_effort":"none",
          "response_format":{"type":"json_object"},"messages":[{"role":"system","content":prompt},
           {"role":"user","content":canonical({"goal":view["goal"],"rows":compact}).decode()}]}
    if len(canonical(body))>2048:
        raise ValueError("Request too large")
    return body


def choose(view,model):
    if configured_model()!=model or model!=GROQ_MODEL:
        raise ProviderUnavailable("provider_configuration_changed")
    body=body_for(view,model)
    allowed={r["id"] for r in view["candidates"]}|{"stop"}
    try:
        with reservation(model,body) as usage:
            conn=http.client.HTTPSConnection("api.groq.com",timeout=20)
            try:
                conn.request("POST","/openai/v1/chat/completions",json.dumps(body),
                             {"Content-Type":"application/json","Authorization":"Bearer "+os.environ["GROQ_API_KEY"]})
                response=conn.getresponse()
                if response.status!=200:
                    raise ProviderUnavailable(http_reason(response.status))
                raw=response.read(65537)
                if len(raw)>65536:
                    raise ProviderUnavailable("response_too_large")
                data=json.loads(raw)
                counts=data.get("usage",{})
                prompt=counts.get("prompt_tokens")
                completion=counts.get("completion_tokens")
                if (type(prompt) is not int or type(completion) is not int or
                        not 0<=completion<=50 or not 0<=prompt or prompt+completion>4096):
                    raise ProviderUnavailable("usage_unverified")
                usage.update(prompt_tokens=prompt,completion_tokens=completion)
                decision=json.loads(data["choices"][0]["message"]["content"])
                if not isinstance(decision,dict) or set(decision)!={"action"} or decision["action"] not in allowed:
                    raise ProviderUnavailable("invalid_action")
                return decision["action"]
            except (OSError,http.client.HTTPException) as exc:
                raise ProviderUnavailable("provider_connection_failed") from exc
            except (ValueError,KeyError,TypeError,IndexError,AttributeError,RecursionError) as exc:
                raise ProviderUnavailable("invalid_provider_response") from exc
            finally:
                conn.close()
    except BudgetError as exc:
        raise ProviderUnavailable(str(exc)) from exc
