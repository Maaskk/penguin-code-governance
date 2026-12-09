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
    "python-debug-output":"print",
}
JAVA_RULES={"weak-java-digest":"digest","WeakDigestLiteral":"digest",
            "review-java-sql-concat":"sql","review-java-des":"cipher"}
OBSERVATIONS={
    "assert_statement","weak_digest_named_call","weak_digest_literal_only",
    "shell_true","yaml_loader_named","pickle_load_named","eval_named_call",
    "tls_verify_false","sql_plus_expression","temporary_name_call","print_named_call",
    "legacy_cipher_named_call","sql_named_call_other_argument","sql_local_may_dependency",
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


def python_observation(raw,line,route):
    tree=ast.parse(raw.decode("utf-8"))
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
        if route=="digest" and n in ("hashlib.md5","hashlib.sha1"):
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
        c=source.lookup(case["file"],case["line"],case["line"])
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
        else:
            observation,extra=java_observation(raw,case["line"],operation)
        if not observation:
            return result
        obs,first,last=observation
        if obs not in OBSERVATIONS or not first==case["line"] or not first<=last<first+80:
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
