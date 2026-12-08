# Hosted inference budget policy

User requirement: preserve limited free quotas, spend zero dollars on inference, and use live calls only for meaningful research or integration. Four provider credentials have been loaded in the operator's local terminal; no credential values are recorded, transmitted to this repository, or available to the assistant. Loaded variables do not prove authentication or free entitlement.

## Required guardrails before expanded hosted execution

- Default to offline execution. Unit, regression, CI and browser tests use fixtures or mocked transport, clearly distinguished from live model evidence.
- Explicitly opt in to each live experiment. Allowlist exact provider/model/endpoint combinations with verified free eligibility. No automatic paid fallback or retry across providers.
- Alibaba generation remains disabled until an actual text-generation quota and Stop-on-Exhaust protection are confirmed. An embedding quota is not a generation quota.
- Verify Gemini and Groq free-tier eligibility and limits; OpenRouter must use a zero-priced free route with no paid fallback and required privacy restrictions. Do not assume a loaded key proves any entitlement.
- Persist per-provider request reservations and conservative token budgets before dispatch. Count ambiguous requests as potentially consumed. Do not automatically replay interrupted in-flight calls. Record sanitized usage and outcome, not credentials.
- Reuse results only with matching model, prompt, input/evidence, policy and tool versions; never silently pass a cached or scripted result off as a new live run.
- Use public benchmark inputs only until explicit review of provider privacy and source authorization. Keep keys out of Git, command arguments, logs, reports and workspace/browser payloads.
- Stop or abstain on quota, uncertainty, transport or validation failure; retain evidence for review.

Proposed first live experiment: one explicitly authorized bounded model decision on public benchmark metadata, no automatic retry. Expand only after verifying the result and provider response. The existing OpenRouter adapter is not yet a shared multi-provider budget ledger. This document defines requirements, not implemented guarantees. No live requests were made in this checkpoint.
