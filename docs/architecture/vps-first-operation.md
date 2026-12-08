# VPS-first model operation

Historical project transcript records a real review flow on the existing VPS and a saved four-role Ollama trace. The current repository deploy/compose.yml defines reports on loopback port 18793 and an optional model profile using ollama/ollama:0.12.6, network alias penguin-model, 1200 MiB-equivalent configured memory limit (1200m), one CPU, persistent penguin-models volume, default qwen2.5:0.5b in the report service. These are repository settings and historical observations, not proof of today's deployed state.

Operator preference: no Mac Ollama generation or model downloads. The Mac-only activation script is superseded for this project. Before changes to the VPS, use the existing trusted SSH account:

    bash scripts/vps_inventory.sh USER_AT_HOST 22

Use the actual SSH destination already known to the operator (no server address or credentials committed here). Strict host key checking stays enabled. The remote commands inspect resources, Docker/Compose metadata, local listeners, installed model names in running Ollama containers, explicit cloud-disable environment flag, and report HTTP status. No model generation, install, pull, restart, privilege escalation or deployment. An unavailable Docker account or stopped service remains unverified. Output may contain private service names/paths; share only relevant project information, not secrets. Missing OLLAMA_NO_CLOUD does not prove cloud use; verify existing version/configuration separately before inference. Do not expose Ollama publicly or alter existing volume. Live inventory not executed in assistant session.
