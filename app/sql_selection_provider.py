"""Single fixed public SQL selection request; no general prompt or source input."""
import http.client
import json
import os

from .claim_provider import configured_model, ProviderUnavailable, http_reason
from .hosted_budget import GROQ_MODEL, BudgetError, reservation
from .sql_selection import validate_view


def request_body(view, model):
    allowed=validate_view(view)
    if model!=GROQ_MODEL or len(allowed)<2:
        raise ValueError("Expected bounded Groq selection context")
    prompt=("Select at most one public Java SQL investigation. The local baseline already "
            "identified SQL-like calls and collection reads. Scanner status describes two custom "
            "rules, not truth. Identifier origin is not proven user input. Prioritize a case "
            "where tracing a collection read to a SQL argument could add useful evidence, "
            "especially a gap in scanner coverage. The local tool will do the tracing. "
            "Return only a JSON object with action equal to a candidate id or stop. "
            "Never assert a vulnerability.")
    return {"model":model,"temperature":0,"max_completion_tokens":50,
            "reasoning_effort":"none","response_format":{"type":"json_object"},
            "messages":[{"role":"system","content":prompt},
                        {"role":"user","content":json.dumps(view,separators=(",",":"))}]}


def choose_sql(view, model):
    if configured_model()!=model or model!=GROQ_MODEL:
        raise ProviderUnavailable("provider_configuration_changed")
    allowed=validate_view(view)
    body=request_body(view,model)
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
                usage.update(data.get("usage",{}))
                result=json.loads(data["choices"][0]["message"]["content"])
                if not isinstance(result,dict) or set(result)!={"action"} or result["action"] not in allowed:
                    raise ProviderUnavailable("invalid_action")
                return result["action"]
            except (OSError,http.client.HTTPException) as exc:
                raise ProviderUnavailable("provider_connection_failed") from exc
            except (ValueError,KeyError,TypeError,IndexError,AttributeError,RecursionError) as exc:
                raise ProviderUnavailable("invalid_provider_response") from exc
            finally:
                conn.close()
    except BudgetError as exc:
        raise ProviderUnavailable(str(exc)) from exc
