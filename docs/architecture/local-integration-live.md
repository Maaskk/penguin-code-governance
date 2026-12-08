# Activate the local R1 integrations

After the validated edfcb56 finishing checkpoint, run:

    bash scripts/local_integration_live.sh --provision-local

Explicit opt-in downloads only the official Gitleaks v8.30.1 multi-architecture image by digest c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f and Qwen2.5:1.5b (about 986 MB; Apache 2.0; public manifest prefix 65ec06548149) if absent. The local service uses loopback only, OLLAMA_NO_CLOUD=1, and requires the server log confirmation of cloud disablement; a pre-existing service is not trusted or stopped. No model credentials, no private source, no remote model generation, no server installs or VPS changes. The script terminates only the local Ollama process it starts. A local configuration or download failure is reported; no retry or paid fallback. Gitleaks runs only synthetic input and exports metadata-only SARIF. Local model experiment uses the existing public benchmark, max two model calls, two tools and checkpoint replay with zero additional work. A valid abstention may result in fewer than two decisions. No new scientific accuracy claim. This is an operator-run script, not executed in the assistant session.

Sources:
- https://github.com/gitleaks/gitleaks/pkgs/container/gitleaks/
- https://ollama.com/library/qwen2.5:1.5b
- https://docs.ollama.com/faq

Results in a new private live-integrations directory. No repeated regression suite. DefectDojo requires its own approved disposable instance and dedicated scope; do not install on VPS yet. Hamza frontend and production acceptance remain separate.

Mac e1acf4b: Gitleaks actual synthetic smoke passed (2 files, 1 observation; positive detected, negative unflagged); local model startup/cloud-disable gate failed before model provisioning or generation. Exact startup failure cause unknown without ollama.log. For further local-only attempts use `bash scripts/local_integration_live.sh --model-only` (may download Qwen if absent). This skips Gitleaks, increases bounded startup wait to 60 iterations, checks the started process remains alive, and distinguishes process exit, API unavailability and missing cloud-disable log. The strict documented cloud-disable confirmation remains mandatory. Inspect prior log first; do not bypass or blindly update/install. Logs may contain environment/path information, redact any credentials before sharing. Shell change pending Mac execution.
