"""Local, bounded investigation of explicitly authorized source excerpts.

No network, model credentials, target execution or automatic security verdicts.
A scripted chooser is a software fixture, never evidence of model intelligence.
"""
from copy import deepcopy
from dataclasses import dataclass
import re

from .source_evidence import EvidenceError, GitEvidence

MAX_TARGETS = 6
MAX_STEPS = 8
MAX_EXCERPT_BYTES = 8192


@dataclass(frozen=True)
class Target:
    id: str
    kind: str
    path: str
    start: int
    end: int


def _validate_targets(targets):
    if not 1 <= len(targets) <= MAX_TARGETS:
        raise ValueError("Invalid target count")
    if any(not isinstance(t, Target) or not isinstance(t.id, str) or
           not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", t.id) or
           t.kind not in ("source", "configuration") or
           type(t.start) is not int or type(t.end) is not int or
           not 1 <= t.start <= t.end or t.end - t.start >= 20 or
           not isinstance(t.path, str)
           for t in targets):
        raise ValueError("Invalid target")
    if len({t.id for t in targets}) != len(targets):
        raise ValueError("Duplicate target ID")
    if len({(t.path, t.start, t.end) for t in targets}) != len(targets):
        raise ValueError("Duplicate excerpt target")
    if not any(t.kind == "source" for t in targets):
        raise ValueError("Source target required")


def investigate(checkout, commit, targets, *, choose=None, max_steps=MAX_STEPS):
    """Run a local investigation; targets come from a trusted caller, not a model.

    'evidence_ready' means requested excerpts were collected and revalidated.
    It does not mean the suspected vulnerability is confirmed or dismissed.
    The result is advisory and must remain subject to human/semantic review.
    """
    targets = tuple(targets)
    _validate_targets(targets)
    if type(max_steps) is not int or not 1 <= max_steps <= MAX_STEPS:
        raise ValueError("Invalid step budget")
    source = GitEvidence(checkout, commit)
    scope = {t.id: t for t in targets}
    collected, failed, events = {}, set(), []
    mode = "deterministic" if choose is None else "scripted_fixture"
    reason = "step_budget_exhausted"
    status = "needs_review"
    for step in range(1, max_steps + 1):
        available = [t.id for t in targets if t.id not in collected and t.id not in failed]
        view = {"available": available, "evidence": collected,
                "unavailable": sorted(failed), "step": step}
        if choose is None:
            action = ({"action": "lookup", "target": available[0]} if available else
                      {"action": "finish", "citations": [c["id"] for c in collected.values()]})
        else:
            try:
                action = choose(deepcopy(view))
            except Exception:
                reason = "chooser_failed"
                break
        if not isinstance(action, dict):
            reason = "invalid_action"
            break
        if action.get("action") == "lookup" and set(action) == {"action", "target"}:
            target_id = action["target"]
            if not isinstance(target_id, str) or target_id not in available:
                reason = "target_not_available"
                break
            target = scope[target_id]
            try:
                citation = source.lookup(target.path, target.start, target.end)
                if len(citation["text"].encode("utf-8")) > MAX_EXCERPT_BYTES:
                    raise EvidenceError("Excerpt budget exceeded")
            except (EvidenceError, UnicodeError):
                failed.add(target_id)
                events.append({"step": step, "action": "lookup", "target": target_id,
                               "status": "unavailable"})
            else:
                collected[target_id] = citation
                events.append({"step": step, "action": "lookup", "target": target_id,
                               "status": "collected", "citation": citation["id"]})
        elif action.get("action") == "finish" and set(action) == {"action", "citations"}:
            refs = action["citations"]
            expected = {c["id"] for c in collected.values()}
            if (not isinstance(refs, list) or len(refs) > MAX_TARGETS or
                    not all(isinstance(ref, str) for ref in refs) or
                    len(set(refs)) != len(refs) or set(refs) != expected):
                reason = "invalid_citations"
            elif set(collected) != set(scope):
                reason = "incomplete_evidence"
            else:
                try:
                    verifier = GitEvidence(checkout, commit)
                    verified = all(verifier.verify(c) for c in collected.values())
                except EvidenceError:
                    verified = False
                if verified:
                    status, reason = "evidence_ready", "citations_revalidated"
                else:
                    reason = "citation_verification_failed"
            events.append({"step": step, "action": "finish", "status": status, "reason": reason})
            break
        elif action == {"action": "stop"}:
            reason = "review_requested"
            break
        else:
            reason = "invalid_action"
            break
    return {"commit": commit, "mode": mode, "status": status, "reason": reason,
            "review_required": True, "model_requests": 0, "evidence": collected,
            "missing_targets": sorted(set(scope) - set(collected)), "events": events}
