"""Strict consumer contract for one-decision hosted receipts.

Validates structure and integrity, not whether a trusted publisher is truthful.
No credentials, model clients or local engine execution are used.
"""
import hashlib
import json
import re


def require(ok):
    if not ok:
        raise ValueError("Invalid hosted receipt")


def exact(obj, keys):
    require(isinstance(obj, dict) and set(obj) == set(keys.split()))


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()


def verify_hosted(envelope):
    exact(envelope, "payload sha256")
    p = envelope["payload"]
    exact(p, "schema repository commit run_id role mode provider model review_required status selected_action decision_steps model_attempts model_responses tool_executions claims events subject input_sha256 request_sha256 runtime_sha256 policy_id usage")
    require(p["schema"] == "appsec.hosted-claim.v1" and p["role"] == "A3" and p["mode"] == "hosted")
    require(matches(p["repository"], r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+") and len(p["repository"]) <= 200)
    require(matches(p["commit"], r"[0-9a-f]{40}|[0-9a-f]{64}") and matches(p["run_id"], r"[A-Za-z0-9_-]{1,80}"))
    require(matches(p["policy_id"], r"[A-Za-z0-9_.-]{1,80}"))
    require((p["provider"] == "groq" and p["model"] == "qwen/qwen3.8-27b") or
            (p["provider"] == "openrouter" and matches(p["model"], r"[A-Za-z0-9._-]{1,80}/[A-Za-z0-9._-]{1,100}:free")))
    require(p["review_required"] is True)
    require(all(integer(p[k], 1, 1) for k in ("decision_steps", "model_attempts", "model_responses")))
    require(integer(p["tool_executions"], 0, 1))
    for k in ("input_sha256", "request_sha256", "runtime_sha256"):
        require(matches(p[k], r"[0-9a-f]{64}"))
    subject = p["subject"]
    exact(subject, "source sink_line citation_ids")
    source = subject["source"]
    require(matches(source, r"[A-Za-z0-9_./$-]{1,512}") and not set(source.split("/")) & {"", ".", ".."})
    require(integer(subject["sink_line"], 1, 2147483647))
    refs = subject["citation_ids"]
    require(isinstance(refs, list) and 1 <= len(refs) <= 6 and all(matches(r, r"[0-9a-f]{64}") for r in refs))
    require(refs == sorted(set(refs)))
    usage = p["usage"]
    exact(usage, "scope prompt_tokens completion_tokens total_tokens")
    require(usage["scope"] == "dedicated_one_request_experiment")
    require(integer(usage["prompt_tokens"], 0, 4096) and integer(usage["completion_tokens"], 0, 50))
    require(integer(usage["total_tokens"], 0, 4096) and usage["total_tokens"] == usage["prompt_tokens"] + usage["completion_tokens"])
    action = p["selected_action"]
    trace = [{"event": "decision_reserved", "step": 1}]
    if action == "stop":
        require(p["claims"] == {} and p["tool_executions"] == 0 and p["status"] == "needs_review")
        trace.append({"event": "review_requested"})
    else:
        require(action in ("verify_resource", "verify_flow") and p["tool_executions"] == 1 and p["status"] == "paused")
        exact(p["claims"], action)
        claim = p["claims"][action]
        exact(claim, "status citation_ids")
        outcome = claim["status"]
        citations = claim["citation_ids"]
        require(outcome in ("supported", "contradicted", "insufficient_evidence"))
        require(isinstance(citations, list) and len(citations) <= 6 and all(matches(r, r"[0-9a-f]{64}") and r in refs for r in citations))
        require(outcome != "supported" or bool(citations))
        trace.extend([{"event": "tool_selected", "tool": action},
                      {"event": "tool_result", "tool": action, "status": outcome}])
    # Canonical comparison distinguishes booleans from integers.
    require(canonical(p["events"]) == canonical(trace))
    raw = canonical(p)
    require(len(raw) <= 16384 and envelope["sha256"] == hashlib.sha256(raw).hexdigest())
    return p
