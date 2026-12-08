"""Export a successful one-decision hosted A3 checkpoint, without inference.

Trusted, quiescent local databases; not a cryptographic provider attestation.
Only the dedicated one-request experiment format is supported.
"""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from .hosted_budget import GROQ_MODEL, RESERVED_TOKENS
from .workspace_handoff import canonical

SCHEMA = "appsec.hosted-claim.v1"
TOOLS = ("verify_resource", "verify_flow")


def require(ok):
    if not ok:
        raise ValueError("Invalid hosted claim receipt")


def hex_id(s):
    return isinstance(s, str) and re.fullmatch(r"[0-9a-f]{64}", s) is not None


def read_only(path):
    path = Path(path).resolve(strict=True)
    require(path.is_file())
    return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)


def project(contract, state, investigation, ledger_model, ledger_limit, rows):
    require(contract["mode"] == state["mode"] == "hosted")
    model = contract["model"]
    require(model == GROQ_MODEL or (isinstance(model, str) and re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+:free", model)))
    provider = "groq" if model == GROQ_MODEL else "openrouter"
    require(state["model"] == model == ledger_model and state["provider"] == provider)
    require(type(ledger_limit) is int and ledger_limit == 1 and contract["budget"][1] == 1)
    require(len(rows) == 1)
    digest, status, reserved, prompt, completion = rows[0]
    require(hex_id(digest) and status == "completed" and reserved == RESERVED_TOKENS)
    require(type(prompt) is int and type(completion) is int and
            0 <= prompt <= reserved and 0 <= completion <= 50 and prompt + completion <= reserved)
    require(all(type(state[k]) is int and state[k] == 1 for k in
                ("decision_steps", "model_attempts", "model_responses")))
    require(state["review_required"] is True and investigation["status"] == "evidence_ready")
    require("provider_failure" not in state)
    require(contract["input"] == hashlib.sha256(json.dumps(investigation, sort_keys=True).encode()).hexdigest())
    commit = state["commit"]
    require(isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit) and commit == investigation["commit"])
    repo = contract["repository"]
    require(isinstance(repo, str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) and len(repo) <= 200)
    run_id = state["run_id"]
    require(isinstance(run_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", run_id))
    binding = investigation["binding"]
    source, line = binding["source"], binding["sink_line"]
    require(isinstance(source, str) and re.fullmatch(r"[A-Za-z0-9_./$-]{1,512}", source) and not set(source.split("/")) & {"", ".", ".."})
    require(type(line) is int and line > 0)
    refs = sorted({c["id"] for c in investigation["evidence"].values()})
    require(0 < len(refs) <= 6 and all(hex_id(r) for r in refs))
    events = state["events"]
    require(isinstance(events, list) and len(events) in (2, 3))
    require(events[0] == {"event": "decision_reserved", "step": 1})
    claims = {}
    if events[1] == {"event": "review_requested"}:
        require(len(events) == 2 and state["claims"] == {} and state["status"] == "needs_review")
        action = "stop"
        trace = [{"event": "decision_reserved", "step": 1}, {"event": "review_requested"}]
    else:
        require(len(events) == 3 and events[1].get("event") == "tool_selected")
        action = events[1]["tool"]
        require(action in TOOLS and set(state["claims"]) == {action} and state["status"] == "paused")
        claim = state["claims"][action]
        outcome = claim["status"]
        require(outcome in ("supported", "contradicted", "insufficient_evidence"))
        citations = claim["citation_ids"]
        require(isinstance(citations, list) and len(citations) <= 6 and all(r in refs for r in citations))
        require(outcome != "supported" or bool(citations))
        require(events[1] == {"event": "tool_selected", "tool": action})
        require(events[2] == {"event": "tool_result", "tool": action, "status": outcome})
        claims[action] = {"status": outcome, "citation_ids": citations}
        trace = [{"event": "decision_reserved", "step": 1},
                 {"event": "tool_selected", "tool": action},
                 {"event": "tool_result", "tool": action, "status": outcome}]
    hashes = contract["hashes"]
    require(isinstance(hashes, dict) and len(hashes) <= 16 and all(hex_id(v) for v in hashes.values()))
    policy = contract["policy_id"]
    require(isinstance(policy, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", policy))
    payload = {"schema": SCHEMA, "repository": repo, "commit": commit, "run_id": run_id,
               "role": "A3", "mode": "hosted", "provider": provider, "model": model,
               "review_required": True, "status": state["status"], "selected_action": action,
               "decision_steps": 1, "model_attempts": 1, "model_responses": 1,
               "tool_executions": len(claims), "claims": claims, "events": trace,
               "subject": {"source": source, "sink_line": line, "citation_ids": refs},
               "input_sha256": contract["input"], "request_sha256": digest,
               "runtime_sha256": hashlib.sha256(canonical(hashes)).hexdigest(), "policy_id": policy,
               "usage": {"scope": "dedicated_one_request_experiment", "prompt_tokens": prompt,
                         "completion_tokens": completion, "total_tokens": prompt + completion}}
    return {"payload": payload, "sha256": hashlib.sha256(canonical(payload)).hexdigest()}


def export_receipt(agent_db, ledger_db, run_id, investigation):
    """Read saved data only. Caller reconstructs authorized immutable evidence."""
    try:
        with closing(read_only(agent_db)) as db:
            row = db.execute("SELECT contract,state FROM claim_runs WHERE id=?", (run_id,)).fetchone()
        require(row is not None)
        contract, state = map(json.loads, row)
        require(state["run_id"] == run_id)
        require(Path(contract["budget"][0]).resolve(strict=True) == Path(ledger_db).resolve(strict=True))
        with closing(read_only(ledger_db)) as db:
            db.execute("BEGIN")
            model, limit = db.execute("SELECT model,request_limit FROM budget WHERE id=1").fetchone()
            rows = db.execute("SELECT digest,status,reserved_tokens,prompt_tokens,completion_tokens FROM requests ORDER BY id LIMIT 2").fetchall()
        return project(contract, state, investigation, model, limit, rows)
    except (OSError, sqlite3.Error, KeyError, TypeError, AttributeError, IndexError, ValueError) as exc:
        raise ValueError("Invalid hosted claim receipt") from exc
