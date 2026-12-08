"""Two separately prompted local Ollama role decisions; fixed loopback only.

No remote endpoint, cloud model, auto-pull, retries or source disclosure.
A loopback service is trusted; operator must ensure cloud access is disabled.
"""
import http.client
import json
import re
from .sql_selection import canonical,digest
from .task_delegation import TOOLS
from .sql_argument_shape import KINDS

MODEL_RE=r"[A-Za-z0-9_.-]{1,64}:[A-Za-z0-9_.-]{1,64}"
ORIGINS=("identifier_origin","literal_origin","unresolved")
FLAGS=("both","sink_only","taint_only","neither")


def require(ok):
    if not ok:
        raise ValueError("Invalid local agent decision")


def model_identity(model,checksum):
    require(isinstance(model,str) and re.fullmatch(MODEL_RE,model) is not None and "cloud" not in model.lower())
    require(isinstance(checksum,str) and re.fullmatch(r"[0-9a-f]{64}",checksum) is not None)
    return {"model":model,"model_digest":checksum,"endpoint":"127.0.0.1:11434","max_decisions":2}


def allowed_actions(role,view):
    require(type(view.get("budget")) is int and view["budget"]==1)
    if role=="A2":
        require(set(view)=={"schema","goal","budget","candidates"} and view["schema"]=="appsec.delegation-view.v1"
                and view["goal"] in ("coverage_gap","argument_shape"))
        rows=view["candidates"]
        require(isinstance(rows,list) and len(rows)<=8)
        for i,r in enumerate(rows,1):
            require(set(r)=={"id","case","tool","scanner","collection_origin"} and r["id"]==f"t{i}"
                    and r["case"] in ("c1","c2","c3","c4") and r["tool"] in TOOLS
                    and r["scanner"] in FLAGS and r["collection_origin"] in ORIGINS)
        require(len({(r["case"],r["tool"]) for r in rows})==len(rows))
    else:
        require(role=="A4" and set(view)=={"schema","first_tool","fact","budget","allowed"}
                and view["schema"]=="appsec.feedback-view.v1" and view["first_tool"] in TOOLS)
        facts=("dependency_observed","dependency_not_observed") if view["first_tool"]==TOOLS[0] else KINDS|{"unknown"}
        require(view["fact"] in facts)
        rows=view["allowed"]
        require(isinstance(rows,list) and len(rows)<=1)
        for r in rows:
            require(set(r)=={"id","tool"} and isinstance(r["id"],str) and re.fullmatch(r"t[1-8]",r["id"])
                    and r["tool"] in TOOLS and r["tool"]!=view["first_tool"])
    return [r["id"] for r in rows]+["stop"]


def request_body(role,view,model,checksum):
    model_identity(model,checksum)
    allowed=allowed_actions(role,view)
    require(len(allowed)>1)
    tool_names={TOOLS[0]:"trace",TOOLS[1]:"shape"}
    legend=("trace: inspect local data dependency from collection read to SQL. "
            "shape: inspect SQL argument syntax. Neither proves a vulnerability. ")
    if role=="A2":
        goal=("Check missing scanner context using source evidence." if view["goal"]=="coverage_gap"
              else "Inspect SQL argument syntax to reduce uncertainty.")
        rows=[" ".join((r["id"],r["case"],tool_names[r["tool"]],r["scanner"],r["collection_origin"]))
              for r in view["candidates"]]
        instructions=("A2 planner. "+goal+" "+legend+
                      "Rows: action case tool scanner_flags collection_origin. "
                      "Select the most relevant available task if it can help. Stop if none can help.\n"+
                      "\n".join(rows))
    else:
        rows=[" ".join((r["id"],tool_names[r["tool"]])) for r in view["allowed"]]
        instructions=("A4 reviewer. "+legend+"First tool: "+tool_names[view["first_tool"]]+
                      ". Observed fact: "+view["fact"]+". "
                      "Choose the remaining tool if useful, or stop if it cannot help.\n"+
                      "\n".join(rows))
    body={"model":model,"stream":False,"prompt":instructions+"\nAllowed actions: "+", ".join(allowed)+
          '\nReturn one JSON object with the key action and one allowed value.',
          "format":{"type":"object","properties":{"action":{"type":"string","enum":allowed}},
                    "required":["action"],"additionalProperties":False},
          "options":{"temperature":0,"num_predict":50,"num_ctx":2048,"seed":42}}
    require(len(canonical(body))<=4096)
    return body


def read_http(method,path,body=None):
    connection=http.client.HTTPConnection("127.0.0.1",11434,timeout=90)
    try:
        connection.request(method,path,body=canonical(body) if body is not None else None,
                           headers={"Content-Type":"application/json"})
        response=connection.getresponse()
        require(response.status==200)
        raw=response.read(262145)
        require(len(raw)<=262144)
        return json.loads(raw)
    finally:
        connection.close()


def choose(role,view,model,checksum,*,read=None):
    read=read or read_http
    body=request_body(role,view,model,checksum)
    # Metadata check cannot download a model. The local operator is responsible
    # for service trust and disabling external network/cloud processing.
    tags=read("GET","/api/tags")
    matches=[r for r in tags["models"] if r.get("name")==model or r.get("model")==model]
    require(len(matches)==1 and matches[0].get("digest","").removeprefix("sha256:")==checksum)
    reply=read("POST","/api/generate",body)
    require(reply.get("model")==model and reply.get("done") is True and reply.get("done_reason") in (None,"stop"))
    decision=json.loads(reply["response"])
    require(isinstance(decision,dict) and set(decision)=={"action"} and decision["action"] in allowed_actions(role,view))
    prompt,completion=reply.get("prompt_eval_count"),reply.get("eval_count")
    require(type(prompt) is int and 0<=prompt<=2048 and type(completion) is int and 1<=completion<=50)
    return {"action":decision["action"],"request_sha256":digest(body),"prompt_tokens":prompt,
            "completion_tokens":completion,"model":model,"model_digest":checksum}


def validate_decision(role,view,identity,decision):
    require(identity==model_identity(identity["model"],identity["model_digest"]))
    require(isinstance(decision,dict) and set(decision)=={"action","request_sha256","prompt_tokens","completion_tokens","model","model_digest"})
    require(decision["model"]==identity["model"] and decision["model_digest"]==identity["model_digest"])
    require(decision["action"] in allowed_actions(role,view))
    require(decision["request_sha256"]==digest(request_body(role,view,identity["model"],identity["model_digest"])))
    require(type(decision["prompt_tokens"]) is int and 0<=decision["prompt_tokens"]<=2048)
    require(type(decision["completion_tokens"]) is int and 1<=decision["completion_tokens"]<=50)
    return decision["action"]
