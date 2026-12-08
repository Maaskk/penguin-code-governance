"""Opt-in, free-only hosted choice adapter. Sends fixed status vocabulary only."""
import http.client
import json
import os
import re

from .hosted_budget import BudgetError, reservation, settings as budget_settings


class ProviderUnavailable(RuntimeError):
    pass


def configured_model():
    model = os.getenv("APPSEC_FREE_MODEL", "")
    if (os.getenv("APPSEC_PUBLIC_BENCHMARK_CONSENT") != "yes" or
            not os.getenv("OPENROUTER_API_KEY") or
            not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+:free", model)):
        raise ProviderUnavailable("free_provider_unconfigured")
    try:
        budget_settings(model)
    except BudgetError as exc:
        raise ProviderUnavailable(str(exc)) from exc
    return model


def choose_claim_tool(view, model):
    if configured_model() != model:
        raise ProviderUnavailable("provider_configuration_changed")
    allowed, claims = view["allowed"], view["claims"]
    tools = {"verify_resource", "verify_flow"}
    if (not isinstance(allowed, list) or set(allowed) != (tools - set(claims)) | {"stop"} or
            any(v not in {"supported", "contradicted", "insufficient_evidence"} for v in claims.values()) or
            not set(claims) <= tools):
        raise ValueError("Invalid provider context")
    prompt = ("Choose the next verification tool for a public benchmark configuration claim. "
              "A resource check tests the algorithm classification; a flow check tests local source flow. "
              "Use prior tool statuses to decide whether to gather remaining evidence or stop for review. "
              "Return only JSON with one action from allowed. Never issue a vulnerability verdict.")
    body = {"model": model, "temperature": 0, "max_tokens": 50,
            "messages": [{"role": "system", "content": prompt},
                         {"role": "user", "content": json.dumps({"allowed": allowed, "claims": claims})}],
            "provider": {"allow_fallbacks": False, "data_collection": "deny",
                         "max_price": {"prompt": 0, "completion": 0, "request": 0}}}
    try:
        with reservation(model, body) as usage:
            conn = http.client.HTTPSConnection("openrouter.ai", timeout=20)
            try:
                conn.request("POST", "/api/v1/chat/completions", json.dumps(body),
                             {"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["OPENROUTER_API_KEY"]})
                response = conn.getresponse()
                if response.status != 200:
                    raise ProviderUnavailable("provider_unavailable")
                raw = response.read(65537)
                if len(raw) > 65536:
                    raise ProviderUnavailable("response_too_large")
                data = json.loads(raw)
                usage.update(data.get("usage", {}))
                action = json.loads(data["choices"][0]["message"]["content"])
                if not isinstance(action, dict) or set(action) != {"action"} or action["action"] not in allowed:
                    raise ProviderUnavailable("invalid_action")
                return action["action"]
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError) as exc:
                raise ProviderUnavailable("provider_failed") from exc
            finally:
                conn.close()
    except BudgetError as exc:
        raise ProviderUnavailable(str(exc)) from exc
