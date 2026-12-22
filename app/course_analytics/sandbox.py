"""Offline aggregate Python expression runner. Only Docker executes the expression."""
import ast
import asyncio
from collections import Counter
import json
import os
import re
import subprocess
import uuid

# Match the immutable Python base in deploy/Dockerfile for local rehearsals.
# The original course environment retains its own pinned image by default.
COURSE_IMAGES = {
    "original": "sha256:02108f5d322dd89f1c9e552442c25acb0543dfdbc455693a5599624f20d9155d",
    "python312": "sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016",
}
IMAGE = COURSE_IMAGES[os.environ.get("APPSEC_COURSE_IMAGE_PROFILE", "original")]
FIELDS = {"case", "scanner_count", "disagreement", "evidence", "asvs"}
EVIDENCE = ("verified", "unknown")
APPLICABILITY = ("mapped", "unknown")
MAX_OUTPUT = 2048
EXPRESSION = """{
    "disagreements": sum(r["disagreement"] for r in rows),
    "by_scanners": {str(k): sum(r["scanner_count"] == k for r in rows) for k in (1,2,3,4)},
    "by_evidence": {k: sum(r["evidence"] == k for r in rows) for k in ("verified","unknown")}
}"""
# The guest receives only a sanitized table and a constrained Python expression.
# No imports, attributes, I/O primitives or statements are available to that expression.
GUEST = """import json, sys
p=json.load(sys.stdin)
scope={"__builtins__":{}, "rows":p["rows"], "sum":sum, "str":str, "len":len}
value=eval(compile(p["expression"], "<aggregate>", "eval"), scope)
print(json.dumps(value, allow_nan=False))
"""


def validate(rows):
    if type(rows) is not list or len(rows) > 128:
        raise ValueError("row_budget")
    seen = set()
    for row in rows:
        if type(row) is not dict or set(row) != FIELDS:
            raise ValueError("unexpected_fields")
        token = row["case"]
        if type(token) is not str or not re.fullmatch(r"c[0-9]{3}", token) or token in seen:
            raise ValueError("invalid_case_token")
        seen.add(token)
        if (type(row["scanner_count"]) is not int or not 1 <= row["scanner_count"] <= 4
            or type(row["disagreement"]) is not bool or row["evidence"] not in EVIDENCE
            or row["asvs"] not in APPLICABILITY):
            raise ValueError("invalid_feature")
    if len(json.dumps(rows).encode()) > 16384:
        raise ValueError("input_budget")


def validate_expression(expression):
    if type(expression) is not str or len(expression.encode()) > 4096:
        raise ValueError("script_budget")
    try:
        tree = ast.parse(expression, mode="eval")
    except (SyntaxError, ValueError):
        raise ValueError("invalid_expression") from None
    allowed = (ast.Expression, ast.Dict, ast.DictComp, ast.Tuple, ast.GeneratorExp,
               ast.comprehension, ast.Name, ast.Load, ast.Store, ast.Subscript,
               ast.Constant, ast.Call, ast.Compare, ast.Eq)
    nodes = list(ast.walk(tree))
    if len(nodes) > 256 or any(not isinstance(n, allowed) for n in nodes):
        raise ValueError("unsupported_expression")
    for node in nodes:
        if isinstance(node, ast.Call) and (not isinstance(node.func, ast.Name)
                                           or node.func.id not in {"sum","len","str"}):
            raise ValueError("unsupported_call")
        if isinstance(node, ast.Name) and node.id not in {"r","k","rows","sum","len","str"}:
            raise ValueError("unsupported_name")


def count_disagreements(rows):
    return sum(1 for row in rows if row["disagreement"])


def group_scanners(rows):
    counts = Counter(row["scanner_count"] for row in rows)
    return {str(i): counts[i] for i in range(1,5)}


def group_evidence(rows):
    counts = Counter(row["evidence"] for row in rows)
    return {state: counts[state] for state in EVIDENCE}


def reference(rows):
    validate(rows)
    return {"disagreements":count_disagreements(rows), "by_scanners":group_scanners(rows),
            "by_evidence":group_evidence(rows)}


def check_output(raw, expected):
    if len(raw) > MAX_OUTPUT:
        raise ValueError("output_budget")
    def unique(pairs):
        if len(pairs) != len(dict(pairs)):
            raise ValueError("duplicate_output_key")
        return dict(pairs)
    try:
        actual = json.loads(raw, object_pairs_hook=unique)
        if json.dumps(actual, sort_keys=True,allow_nan=False) != json.dumps(expected, sort_keys=True):
            raise ValueError("incorrect_result")
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("invalid_output") from None
    return actual


def local_docker():
    def query(cmd):
        return subprocess.check_output(["docker", *cmd], timeout=8, stderr=subprocess.DEVNULL).decode().strip()
    context = query(["context","show"])
    endpoint = query(["context","inspect",context,"--format","{{.Endpoints.docker.Host}}"])
    if not endpoint.startswith(("npipe://", "unix:///")):
        raise ValueError("local_engine_required")
    docker = ["docker","--context",context]
    info = json.loads(query(["--context",context,"image","inspect",IMAGE]))[0]
    if info["Id"] != IMAGE or info["Os"] != "linux" or info["Config"].get("Volumes"):
        raise ValueError("image_not_verified")
    return docker


def command(docker, name, program=GUEST):
    return [*docker,"run","--pull=never","--rm","--interactive","--name",name,
            "--network=none","--read-only","--cap-drop=ALL","--security-opt=no-new-privileges",
            "--user=65534:65534","--cpus=0.5","--memory=64m","--memory-swap=64m",
            "--pids-limit=16","--log-driver=none","--entrypoint=python",IMAGE,"-I","-S","-c",program]


async def execute(argv, data, timeout=8):
    proc = await asyncio.create_subprocess_exec(*argv, stdin=-1, stdout=-1,
                                                stderr=asyncio.subprocess.DEVNULL)
    async def exchange():
        proc.stdin.write(data)
        await proc.stdin.drain()
        proc.stdin.close()
        try:
            await proc.stdout.readexactly(MAX_OUTPUT+1)
        except asyncio.IncompleteReadError as exc:
            raw = exc.partial
        else:
            raise ValueError("output_budget")
        if await proc.wait() != 0:
            raise ValueError("script_failed")
        return raw

    try:
        return await asyncio.wait_for(exchange(), timeout)
    except asyncio.TimeoutError as exc:
        raise TimeoutError("sandbox_timeout") from exc
    finally:
        if proc.returncode is None:
            proc.kill()
            # Release a paused pipe before waiting after an output overflow.
            while await proc.stdout.read(8192):
                pass
            await proc.wait()


def run(rows, expression):
    expected = reference(rows)
    validate_expression(expression)
    engine = local_docker()
    name = "course-analytics-"+uuid.uuid4().hex
    try:
        data = json.dumps({"rows":rows,"expression":expression}).encode()
        raw = asyncio.run(execute(command(engine,name),data))
        return check_output(raw,expected)
    finally:
        # Handles timeout/disconnect if the engine had accepted the named container.
        subprocess.run([*engine,"rm","-f",name],stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
