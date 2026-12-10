"""Local parse-only product investigation dispatch for known scanner rules.

No source excerpts, string literal values, subprocess stderr, arbitrary tool
selection or target execution are retained. A syntactic observation is not a
security verdict. Existing benchmark-only configuration and dataflow tools
retain their narrow contracts.
"""
import ast
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
from .source_evidence import EvidenceError
from .sql_evidence import inventory
from .sql_read_flow import trace

PY_RULES={
    "review-python-assert":"assert", "B101":"assert",
    "review-md5":"digest", "B324":"digest",
    "review-python-shell":"shell",
    "review-python-yaml-loader":"yaml",
    "review-python-pickle":"pickle",
    "review-python-eval":"eval",
    "review-python-tls-disabled":"tls",
    "review-python-sql-concat":"sql",
    "review-python-mktemp":"temp",
    "python-debug-output":"print", "B310":"urlopen", "B105":"password_literal",
}
JAVA_RULES={"weak-java-digest":"digest","WeakDigestLiteral":"digest",
            "review-java-sql-concat":"sql","review-java-des":"cipher"}
DOCKER_RULES={"DS-0002":"docker_user","AVD-DS-0002":"docker_user","DS002":"docker_user",
              "DS-0026":"docker_healthcheck","AVD-DS-0026":"docker_healthcheck","DS026":"docker_healthcheck"}
OBSERVATIONS={
    "assert_statement","weak_digest_named_call","weak_digest_literal_only",
    "shell_true","yaml_loader_named","pickle_load_named","eval_named_call",
    "tls_verify_false","sql_plus_expression","temporary_name_call","print_named_call",
    "legacy_cipher_named_call","sql_named_call_other_argument","sql_local_may_dependency",
    "urlopen_named_call","urlopen_literal_http_scheme","urlopen_literal_other_scheme",
    "password_like_literal","docker_stage_user_missing","docker_stage_root_user",
    "docker_stage_numeric_nonroot_user","docker_stage_named_or_dynamic_user",
    "docker_stage_healthcheck_missing","docker_stage_healthcheck_disabled","docker_stage_healthcheck_declared",
}
STATUSES={"syntactic_observation","insufficient_evidence","not_routed","restricted","budget_deferred"}
MAX_SEMANTIC_CASES=8
CITATION_KEYS=("id","commit","path","blob","sha256","start","end")


def name(node):
    if isinstance(node,ast.Name):
        return node.id
    if isinstance(node,ast.Attribute):
        return name(node.value)+"."+node.attr
    return ""


def flag(node,key,value):
    return any(k.arg==key and isinstance(k.value,ast.Constant) and k.value.value is value for k in node.keywords)


PASSWORD_NAME=re.compile(r"(?:^|_)(?:password|passwd|pass|pwd|secret|token)(?:_|$)",re.I)
URL_CALLS={"urllib.request.urlopen","urllib.request.urlretrieve","urllib.urlopen","urllib.urlretrieve",
           "urllib2.urlopen","urllib2.Request","urllib.request.URLopener","urllib.request.FancyURLopener"}


def imported_names(tree):
    # Lexical import evidence only; no claim about control-flow or name binding.
    names={}
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            for alias in node.names:
                key=alias.asname or alias.name.split(".")[0]
                value=alias.name if alias.asname else key
                names.setdefault(key,set()).add(value)
        elif isinstance(node,ast.ImportFrom) and node.level==0 and node.module:
            for alias in node.names:
                if alias.name!="*":
                    names.setdefault(alias.asname or alias.name,set()).add(node.module+"."+alias.name)
    return {k:next(iter(v)) for k,v in names.items() if len(v)==1}


def password_target(node):
    if isinstance(node,(ast.Name,ast.Attribute)):
        return bool(PASSWORD_NAME.search(node.id if isinstance(node,ast.Name) else node.attr))
    if isinstance(node,ast.Subscript) and isinstance(node.slice,ast.Constant) and isinstance(node.slice.value,str):
        return bool(PASSWORD_NAME.search(node.slice.value))
    return False


def password_hits(tree,line):
    hits=[]
    def add(value,target):
        if (isinstance(value,ast.Constant) and isinstance(value.value,str)
                and value.value and value.lineno==line and password_target(target)):
            hits.append(value)
    for node in ast.walk(tree):
        if isinstance(node,ast.Assign):
            for target in node.targets:
                add(node.value,target)
        elif isinstance(node,ast.AnnAssign):
            add(node.value,node.target)
        elif isinstance(node,ast.Compare):
            for left,right in zip([node.left]+node.comparators,node.comparators):
                add(right,left)
                add(left,right)
        elif isinstance(node,ast.Dict):
            for key,value in zip(node.keys,node.values):
                if isinstance(key,ast.Constant) and isinstance(key.value,str) and PASSWORD_NAME.search(key.value):
                    if isinstance(value,ast.Constant) and isinstance(value.value,str) and value.value and value.lineno==line:
                        hits.append(value)
    unique={id(n):n for n in hits}
    if len(unique)!=1:
        return None
    node=next(iter(unique.values()))
    return "password_like_literal",line,node.end_lineno


def python_observation(raw,line,route):
    tree=ast.parse(raw.decode("utf-8"))
    if route=="password_literal":
        return password_hits(tree,line)
    aliases=imported_names(tree) if route=="urlopen" else {}
    hits=[]
    for node in ast.walk(tree):
        if getattr(node,"lineno",None)!=line:
            continue
        if route=="assert" and isinstance(node,ast.Assert):
            hits.append(("assert_statement",node))
        if not isinstance(node,ast.Call):
            continue
        n=name(node.func)
        obs=None
        if route=="urlopen":
            first,sep,rest=n.partition(".")
            resolved=aliases.get(first,first)+(sep+rest if sep else "")
            if resolved in URL_CALLS:
                obs="urlopen_named_call"
                value=node.args[0] if node.args else next((k.value for k in node.keywords if k.arg=="url"),None)
                if isinstance(value,ast.Constant) and isinstance(value.value,str):
                    scheme=re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):",value.value)
                    if scheme:
                        obs="urlopen_literal_http_scheme" if scheme[1].lower() in ("http","https") else "urlopen_literal_other_scheme"
        elif route=="digest" and n in ("hashlib.md5","hashlib.sha1"):
            obs="weak_digest_named_call"
        elif route=="shell" and n=="subprocess.run" and flag(node,"shell",True):
            obs="shell_true"
        elif route=="yaml" and n=="yaml.load" and any(k.arg=="Loader" and name(k.value)=="yaml.Loader" for k in node.keywords):
            obs="yaml_loader_named"
        elif route=="pickle" and n=="pickle.loads":
            obs="pickle_load_named"
        elif route=="eval" and n=="eval":
            obs="eval_named_call"
        elif route=="tls" and n=="requests.get" and flag(node,"verify",False):
            obs="tls_verify_false"
        elif route=="sql" and n.endswith(".execute") and node.args and isinstance(node.args[0],ast.BinOp) and isinstance(node.args[0].op,ast.Add):
            obs="sql_plus_expression"
        elif route=="temp" and n=="tempfile.mktemp":
            obs="temporary_name_call"
        elif route=="print" and n=="print":
            obs="print_named_call"
        if obs:
            hits.append((obs,node))
    if len(hits)!=1:
        return None
    obs,node=hits[0]
    return obs,line,node.end_lineno


def java_observation(raw,line,route):
    """Compile trusted parser only. Reuse SQL inventory and trace on one immutable blob."""
    helper=Path(__file__).with_name("java")/"ProductSyntax.java"
    with tempfile.TemporaryDirectory(prefix="penguin-semantic-") as tmp:
        root=Path(tmp)
        target=root/"Input.java"
        target.write_bytes(raw)
        subprocess.run(["javac","-proc:none","-d",tmp,str(helper)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=45)
        response=subprocess.run(["java","-Xmx128m","-cp",tmp,"ProductSyntax",str(target),str(line),route],
                                capture_output=True,check=True,text=True,timeout=15)
        parts=response.stdout.strip().split("\t")
        if len(parts)!=3 or parts[0] not in OBSERVATIONS or not all(re.fullmatch(r"[0-9]{1,9}",x) for x in parts[1:]):
            return None,[]
        first,last=map(int,parts[1:])
        additional=[]
        if route=="sql":
            # Existing tools report lexical call names and local may-dependencies,
            # not source-to-sink exploitability. Never use labels from benchmarks.
            manifest=[{"file":"Input.java","sha256":hashlib.sha256(raw).hexdigest()}]
            calls=[x for x in inventory(root,manifest) if x["line"]==line and x["kind"] in ("jdbc_call","framework_call")]
            if len(calls)==1:
                for row in trace(root,manifest):
                    if row["sink_line"]==line and row["method"]==calls[0]["detail"]:
                        additional.append(row["read_line"])
        return (parts[0],first,last),sorted(set(additional))[:8]


def dockerfile_path(path):
    name=Path(path).name.lower()
    return name=="dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def docker_stages(raw):
    """Conservative lexical Dockerfile subset, not a build or image evaluator.

    Reject heredocs, custom escape syntax, ONBUILD and uncertain continuations.
    Stage ranges include every instruction; no inherited base-image assumptions.
    """
    if len(raw)>256*1024 or b"\0" in raw or b"\r" in raw.replace(b"\r\n",b""):
        return None
    text=raw.decode("utf-8").replace("\r\n","\n")
    if any(ord(c)<32 and c not in "\t\n" or ord(c)==127 for c in text):
        return None
    lines=text.split("\n")
    if lines[-1]=="":
        lines.pop()
    if not 0<len(lines)<=2000:
        return None
    stages=[]; pending=None
    allowed={"FROM","ARG","RUN","COPY","ADD","USER","HEALTHCHECK","WORKDIR","ENV","CMD",
             "ENTRYPOINT","LABEL","EXPOSE","VOLUME","STOPSIGNAL","SHELL","MAINTAINER"}
    for number,line in enumerate(lines,1):
        if len(line)>4096:
            return None
        stripped=line.strip()
        if re.match(r"#\s*escape\s*=",stripped,re.I):
            return None
        if not stripped or stripped.startswith("#"):
            if pending is not None:
                return None
            continue
        if "<<" in stripped:
            return None
        if pending is None:
            first=number
            text=stripped
        else:
            first,text=pending
            text+=" "+stripped
        if text.endswith("\\"):
            if text.endswith("\\\\"):
                return None
            pending=(first,text[:-1])
            continue
        pending=None
        match=re.fullmatch(r"([A-Za-z]+)\s+(.+)",text)
        if not match:
            return None
        op,arg=match[1].upper(),match[2].strip()
        if op not in allowed:
            return None
        if op=="FROM":
            if stages:
                stages[-1]["end"]=first-1
            stages.append({"start":first,"end":len(lines),"instructions":[]})
        elif not stages:
            if op!="ARG":
                return None
        else:
            stages[-1]["instructions"].append((op,arg,first,number))
    return stages if pending is None and stages else None


def docker_observation(raw,line,route):
    stages=docker_stages(raw)
    if not stages:
        return None
    if line==0:
        if len(stages)!=1:
            return None
        stage=stages[0]
    else:
        selected=[s for s in stages if s["start"]<=line<=s["end"]]
        if len(selected)!=1:
            return None
        stage=selected[0]
    if stage["end"]-stage["start"]>=80:
        return None
    instructions=stage["instructions"]
    if route=="docker_user":
        values=[r[1] for r in instructions if r[0]=="USER"]
        if not values:
            obs="docker_stage_user_missing"
        else:
            value=values[-1]
            if re.fullmatch(r"(?:root|0+)(?::[A-Za-z0-9_.-]+)?",value):
                obs="docker_stage_root_user"
            elif re.fullmatch(r"[1-9][0-9]*(?::[A-Za-z0-9_.-]+)?",value):
                obs="docker_stage_numeric_nonroot_user"
            else:
                obs="docker_stage_named_or_dynamic_user"
    elif route=="docker_healthcheck":
        values=[r[1] for r in instructions if r[0]=="HEALTHCHECK"]
        if not values:
            obs="docker_stage_healthcheck_missing"
        elif values[-1].upper()=="NONE":
            obs="docker_stage_healthcheck_disabled"
        elif re.match(r"^(?:--[a-z-]+=[^\s]+\s+)*CMD\s+\S",values[-1],re.I):
            obs="docker_stage_healthcheck_declared"
        else:
            return None
    else:
        return None
    return obs,stage["start"],stage["end"]


def route_for(case):
    routes=set()
    if case["kind"]!="scanner_finding":
        return None
    for e in case["evidence"]:
        rule=e.get("rule","").split(".")[-1]
        tool=e["tool"]
        if case["file"].endswith(".py") and tool in ("semgrep","bandit") and rule in PY_RULES:
            routes.add(("python",PY_RULES[rule]))
        elif case["file"].endswith(".java") and tool in ("semgrep","pmd") and rule in JAVA_RULES:
            routes.add(("java",JAVA_RULES[rule]))
        elif dockerfile_path(case["file"]) and tool=="trivy-iac" and rule in DOCKER_RULES:
            routes.add(("dockerfile",DOCKER_RULES[rule]))
    return next(iter(routes)) if len(routes)==1 else None


def inspect_case(source,case,anchor,*,allowed=True):
    result={"status":"not_routed","tool":None,"observations":[],"citations":[],"review_required":True}
    if anchor["status"]=="restricted":
        return dict(result,status="restricted")
    route=route_for(case)
    if not route:
        return result
    language,operation=route
    result["tool"]="syntax."+language+"."+operation
    if not allowed:
        return dict(result,status="budget_deferred")
    if source is None or anchor["status"]!="verified_location_not_semantics":
        return dict(result,status="insufficient_evidence")
    result["status"]="insufficient_evidence"
    try:
        line=case["line"] or (1 if language=="dockerfile" else 0)
        c=source.lookup(case["file"],line,line)
        if not source.verify(c) or {k:c[k] for k in CITATION_KEYS}!=anchor["citation"]:
            return result
        raw=source._git("cat-file","blob",c["blob"])
        if len(raw)>256*1024 or hashlib.sha256(raw).hexdigest()!=c["sha256"] or b"\0" in raw:
            return result
        if b"\r" in raw.replace(b"\r\n",b"") or (language=="java" and re.search(rb"\\u+[0-9a-fA-F]{4}",raw)):
            return result
        extra=[]
        if language=="python":
            observation=python_observation(raw,case["line"],operation)
        elif language=="dockerfile":
            observation=docker_observation(raw,case["line"],operation)
        else:
            observation,extra=java_observation(raw,case["line"],operation)
        if not observation:
            return result
        obs,first,last=observation
        located=(first<=case["line"]<=last or case["line"]==0) if language=="dockerfile" else first==case["line"]
        if obs not in OBSERVATIONS or not located or not first<=last<first+80:
            return result
        citations=[source.lookup(case["file"],first,last)]
        for n in extra:
            citations.append(source.lookup(case["file"],n,n))
        if not all(x["sha256"]==c["sha256"] and source.verify(x) for x in citations):
            return result
        return dict(result,status="syntactic_observation",
                    observations=[obs]+(["sql_local_may_dependency"] if extra else []),
                    citations=[{k:x[k] for k in CITATION_KEYS} for x in citations])
    except (EvidenceError,OSError,ValueError,TypeError,KeyError,UnicodeError,SyntaxError,
            RecursionError,subprocess.SubprocessError):
        return result
