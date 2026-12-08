"""Bounded A3 claim investigation with durable decisions and real verifier tools.

Trusted local storage and caller; no automatic vulnerability or release verdict.
"""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from .hosted_budget import GROQ_MODEL, settings as budget_settings

from .claim_provider import ProviderUnavailable, choose_claim_tool, configured_model, safe_reason
from .config_claims import verify_config_claim
from .java_flow_claims import verify_java_flow
from .source_evidence import GitEvidence

TOOLS = ("verify_resource", "verify_flow")
STATUSES = {"supported", "contradicted", "insufficient_evidence"}
EVIDENCE_FIRST = "evidence-first-v2"


class AgentError(ValueError):
    pass


def _outcome(claims):
    if any(c["status"] == "contradicted" for c in claims.values()):
        return "claim_contradicted"
    if set(claims) == set(TOOLS) and all(c["status"] == "supported" for c in claims.values()):
        return "claims_supported"
    return "needs_review"


def _save(db, run_id, state):
    db.execute("UPDATE claim_runs SET state=? WHERE id=?", (json.dumps(state, sort_keys=True), run_id))


def advance_claims(database, run_id, repository, checkout, investigation, resource_root, command,
                   *, mode="deterministic", choose=None, policy_id="local-v1"):
    """Advance one decision/tool operation. Never retry an ambiguous in-flight call.

    choose is trusted local code, not a sandbox. It receives status enums only.
    Only scripted fixtures accept a callback. Hosted mode uses the fixed adapter.
    """
    if (not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", run_id) or
            not isinstance(repository, str) or not 1 <= len(repository) <= 256 or
            not isinstance(policy_id, str) or not 1 <= len(policy_id) <= 256 or
            mode not in ("deterministic", "scripted_fixture", "hosted") or
            (choose is not None) != (mode == "scripted_fixture")):
        raise AgentError("Invalid execution contract")
    if investigation.get("status") != "evidence_ready" or not investigation.get("evidence"):
        raise AgentError("Verified binding required")
    checkout = Path(checkout).resolve()
    source = GitEvidence(checkout, investigation["commit"])
    if not all(source.verify(c) for c in investigation["evidence"].values()):
        raise AgentError("Investigation evidence changed")
    model = None
    if mode == "hosted":
        try:
            model = configured_model()
        except ProviderUnavailable as exc:
            return {"run_id": run_id, "commit": investigation["commit"], "mode": mode,
                    "status": "provider_unavailable", "reason": safe_reason(exc),
                    "review_required": True, "decision_steps": 0, "model_attempts": 0,
                    "model_responses": 0, "claims": {}, "events": []}
    names = ("claim_agent.py", "config_claims.py", "java_flow_claims.py", "source_evidence.py",
             "config_investigation.py", "java/VerifyDigestFlow.java", "claim_provider.py", "hosted_budget.py")
    contract = json.dumps({"repository": repository, "checkout": str(checkout),
                           "input": hashlib.sha256(json.dumps(investigation, sort_keys=True).encode()).hexdigest(),
                           "resource_root": str(resource_root), "mode": mode, "policy_id": policy_id, "model": model,
                           "budget": [str(budget_settings(model)[0]), budget_settings(model)[1]] if mode == "hosted" else None,
                           "hashes": {n: hashlib.sha256((Path(__file__).parent / n).read_bytes()).hexdigest()
                                      for n in names}}, sort_keys=True)
    with closing(sqlite3.connect(database, timeout=15)) as db:
        with db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS claim_runs (id TEXT PRIMARY KEY, contract TEXT NOT NULL, state TEXT NOT NULL)")
            initial = {"run_id": run_id, "commit": investigation["commit"], "mode": mode,
                       "status": "paused", "review_required": True, "decision_steps": 0,
                       "model_attempts": 0, "model_responses": 0, "claims": {}, "events": []}
            if mode == "hosted":
                initial.update(model=model, provider="groq" if model == GROQ_MODEL else "openrouter")
            db.execute("INSERT OR IGNORE INTO claim_runs VALUES (?,?,?)", (run_id, contract, json.dumps(initial)))
            saved_contract, raw = db.execute("SELECT contract,state FROM claim_runs WHERE id=?", (run_id,)).fetchone()
            if saved_contract != contract:
                raise AgentError("Execution contract changed")
            state = json.loads(raw)
            if state["status"] != "paused":
                return state
            available = [t for t in TOOLS if t not in state["claims"]]
            if not available or state["decision_steps"] >= 2:
                state["status"] = _outcome(state["claims"])
                _save(db, run_id, state)
                return state
            if mode == "hosted" and policy_id == EVIDENCE_FIRST and state["claims"]:
                if any(c["status"] == "contradicted" for c in state["claims"].values()):
                    state["status"] = "claim_contradicted"
                    state["events"].append({"event": "policy_stop", "reason": "contradiction"})
                    _save(db, run_id, state)
                    return state
            use_model = mode == "hosted" and not (
                policy_id == EVIDENCE_FIRST and state["claims"])
            state["decision_steps"] += 1
            if use_model:
                state["model_attempts"] += 1
            state["status"] = "in_flight"
            state["events"].append({"step": state["decision_steps"], "event": "decision_reserved"})
            _save(db, run_id, state)
        # The reservation is durable before the external decision or verifier.
        view = {"allowed": available + ["stop"],
                "claims": {k: v["status"] for k, v in state["claims"].items()}}
        try:
            if use_model:
                if policy_id == EVIDENCE_FIRST:
                    view["policy"] = EVIDENCE_FIRST
                action = choose_claim_tool(view, model)
                state["model_responses"] += 1
            elif mode == "scripted_fixture":
                action = choose(view)
            else:
                action = available[0]
                if mode == "hosted":
                    state["events"].append({"event": "policy_selected", "tool": action,
                                            "reason": "remaining_independent_verifier"})
        except ProviderUnavailable as exc:
            action = None
            state["provider_failure"] = safe_reason(exc)
        except Exception:
            action = None
        if not isinstance(action, str) or action not in available + ["stop"]:
            state["status"] = _outcome(state["claims"])
            state["events"].append({"event": "decision_unavailable_or_invalid"})
        elif action == "stop":
            state["status"] = _outcome(state["claims"])
            state["events"].append({"event": "review_requested"})
        else:
            state["events"].append({"event": "tool_selected", "tool": action})
            try:
                claim = (verify_config_claim(checkout, investigation) if action == "verify_resource" else
                         verify_java_flow(checkout, investigation, resource_root, command))
                if claim["status"] not in STATUSES:
                    raise AgentError("Invalid verifier result")
            except Exception:
                claim = {"status": "insufficient_evidence", "reason": "tool_failed", "citation_ids": []}
            state["claims"][action] = claim
            state["events"].append({"event": "tool_result", "tool": action, "status": claim["status"]})
            state["status"] = _outcome(state["claims"]) if len(state["claims"]) == len(TOOLS) else "paused"
        with db:
            db.execute("BEGIN IMMEDIATE")
            _save(db, run_id, state)
        return state
