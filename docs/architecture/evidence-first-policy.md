# Evidence-first A3 policy v2

The first Groq experiment (local-v1) returned stop, one valid response, 107 tokens, no tool. Keep that evidence intact.

Opt-in evidence-first-v2 clarifies that verifier tools have access to authorized source, while the provider receives only fixed tool names and status enums. Genuine abstention remains available; no vulnerability verdict. First model action selects either verifier or stop. On resume, contradiction terminates the compound claim. Otherwise the one remaining independent verifier is selected locally. Insufficient evidence does not become supported. Human review remains required.

Maximum one hosted decision and two verification steps; distinguish model and policy-selected events. No retry or fallback. Existing durable reservation, public benchmark and free-route requirements remain. local-v1 remains default; separate database required for v2 because runtime hashes and policy bind checkpoints. Existing hosted receipt v1 supports only first checkpoint, not completed mixed trace. Extend schema before publishing completed v2 runs. Not a complete multi-agent system or proof of accuracy. Three offline tests authored, not executed. No inference used.
