"""Free-only hosted scheduler. Sends fixed vocabulary and counters exclusively."""
import http.client
import json
import os
import re
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app.hosted_budget import BudgetError, reservation, settings as budget_settings

ENGINES = ("semgrep", "pmd")
PROMPT = ("Schedule a static analysis of a public Java benchmark. Both engines are required. "
          "Select a pending engine, retry an incomplete engine if useful, or stop if human review is needed. "
          "Respond only with a JSON object containing action.")


class Unavailable(Exception):
    """A safe, content-free diagnostic suitable for a checkpoint."""


def settings():
    model = os.getenv("APPSEC_FREE_MODEL", "")
    if (os.getenv("APPSEC_PUBLIC_BENCHMARK_CONSENT") != "yes" or
            not os.getenv("OPENROUTER_API_KEY") or
            not re.fullmatch(r"[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+:free", model)):
        raise Unavailable("free_provider_unconfigured")
    try:
        budget_settings(model)
    except BudgetError as exc:
        raise Unavailable(str(exc)) from exc
    return model


def choose(states, allowed):
    model = settings()
    if set(states) != set(ENGINES) or any(v not in ("pending", "incomplete", "parsed") for v in states.values()):
        raise ValueError("Unsupported planner state")
    if not allowed or any(x not in ENGINES for x in allowed):
        raise ValueError("Unsupported planner action")
    body = dict(model=model, temperature=0, max_tokens=50,
                messages=[dict(role="system", content=PROMPT),
                          dict(role="user", content=json.dumps({"state": states, "allowed": [*allowed, "stop"]}))],
                provider=dict(allow_fallbacks=False, data_collection="deny",
                              max_price=dict(prompt=0, completion=0, request=0)))
    try:
        with reservation(model, body) as usage:
            conn = http.client.HTTPSConnection("openrouter.ai", timeout=20)
            try:
                conn.request("POST", "/api/v1/chat/completions", json.dumps(body),
                             {"Content-Type":"application/json", "Authorization":"Bearer "+os.environ["OPENROUTER_API_KEY"]})
                response = conn.getresponse()
                if response.status != 200:
                    raise Unavailable("quota_or_rate_limit" if response.status == 429 else f"provider_http_{response.status}")
                payload = response.read(65537)
                if len(payload) > 65536:
                    raise Unavailable("provider_response_oversize")
                data = json.loads(payload)
                action = json.loads(data["choices"][0]["message"]["content"])
                if not isinstance(action, dict) or set(action) != {"action"} or action["action"] not in [*allowed, "stop"]:
                    raise Unavailable("invalid_provider_action")
                usage.update(data.get("usage", {}))
                counts = {k:usage[k] for k in ("prompt_tokens", "completion_tokens")
                          if type(usage.get(k)) is int and usage[k] >= 0}
                return action["action"], counts
            except (OSError, http.client.HTTPException) as exc:
                raise Unavailable("provider_connection_failed") from exc
            except (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError) as exc:
                raise Unavailable("invalid_provider_response") from exc
            finally:
                conn.close()
    except BudgetError as exc:
        raise Unavailable(str(exc)) from exc
