"""Opt-in, free-only hosted choice adapter. Sends fixed status vocabulary only."""
import http.client
import json
import os
import re

from .hosted_budget import BudgetError, GROQ_MODEL, reservation, settings as budget_settings


class ProviderUnavailable(RuntimeError):
    pass


SAFE_REASONS = frozenset({
    "free_provider_unconfigured", "provider_configuration_changed", "groq_free_tier_unconfirmed",
    "hosted_budget_unconfigured", "private_ledger_directory_required",
    "private_ledger_required", "request_budget_invalid",
    "budget_contract_changed", "budget_exhausted_or_uncertain", "usage_unverified",
    "provider_http_400", "provider_http_401", "provider_http_402",
    "provider_http_403", "provider_http_404", "provider_http_408",
    "provider_http_422", "provider_http_429", "provider_http_500",
    "provider_http_502", "provider_http_503", "provider_http_504",
    "provider_http_other", "response_too_large", "invalid_action",
    "provider_connection_failed", "invalid_provider_response",
})


def safe_reason(exc):
    reason = str(exc)
    return reason if reason in SAFE_REASONS else "provider_failure"


def http_reason(status):
    code = f"provider_http_{status}"
    return code if code in SAFE_REASONS else "provider_http_other"


def configured_model():
    model = os.getenv("APPSEC_FREE_MODEL", "")
    if os.getenv("APPSEC_PUBLIC_BENCHMARK_CONSENT") != "yes":
        raise ProviderUnavailable("free_provider_unconfigured")
    if model == GROQ_MODEL:
        if os.getenv("APPSEC_GROQ_FREE_CONFIRMED") != "yes":
            raise ProviderUnavailable("groq_free_tier_unconfirmed")
        if not os.getenv("GROQ_API_KEY"):
            raise ProviderUnavailable("free_provider_unconfigured")
    elif (not os.getenv("OPENROUTER_API_KEY") or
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
    if view.get("policy") == "evidence-first-v2":
        prompt = ("Investigate a public benchmark configuration claim, not whether a vulnerability is confirmed. "
                  "The local verifier tools have read-only access to authorized evidence; you do not need source text. "
                  "Choose verify_resource to independently check algorithm classification, or verify_flow to check local configuration-to-digest flow. "
                  "Prefer gathering evidence when an allowed verifier can answer an open question. "
                  "Stop only if neither allowed verifier can help; uncertainty about the final vulnerability is not a reason to skip verification. "
                  "Return only JSON with one action from allowed. Never issue a vulnerability verdict.")
    body = {"model": model, "temperature": 0, "max_tokens": 50,
            "messages": [{"role": "system", "content": prompt},
                         {"role": "user", "content": json.dumps({"allowed": allowed, "claims": claims})}],
            "provider": {"allow_fallbacks": False, "data_collection": "deny",
                         "max_price": {"prompt": 0, "completion": 0, "request": 0}}}
    if model == GROQ_MODEL:
        body.pop("provider")
        body["max_completion_tokens"] = body.pop("max_tokens")
        body["reasoning_effort"] = "none"
        body["response_format"] = {"type": "json_object"}
        host, path, variable = "api.groq.com", "/openai/v1/chat/completions", "GROQ_API_KEY"
    else:
        host, path, variable = "openrouter.ai", "/api/v1/chat/completions", "OPENROUTER_API_KEY"
    try:
        with reservation(model, body) as usage:
            conn = http.client.HTTPSConnection(host, timeout=20)
            try:
                conn.request("POST", path, json.dumps(body),
                             {"Content-Type": "application/json", "Authorization": "Bearer " + os.environ[variable]})
                response = conn.getresponse()
                if response.status != 200:
                    raise ProviderUnavailable(http_reason(response.status))
                raw = response.read(65537)
                if len(raw) > 65536:
                    raise ProviderUnavailable("response_too_large")
                data = json.loads(raw)
                usage.update(data.get("usage", {}))
                action = json.loads(data["choices"][0]["message"]["content"])
                if not isinstance(action, dict) or set(action) != {"action"} or action["action"] not in allowed:
                    raise ProviderUnavailable("invalid_action")
                return action["action"]
            except (OSError, http.client.HTTPException) as exc:
                raise ProviderUnavailable("provider_connection_failed") from exc
            except (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError) as exc:
                raise ProviderUnavailable("invalid_provider_response") from exc
            finally:
                conn.close()
    except BudgetError as exc:
        raise ProviderUnavailable(str(exc)) from exc
