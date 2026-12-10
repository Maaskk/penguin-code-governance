# Ecosystem CLI adapters (I02, I03, I06, I07, I08)

The optional enrolled_full registry field ecosystem is
{"images":{"syft":"anchore/syft@sha256:...","checkov":"bridgecrew/checkov@sha256:...",
"zizmor":"ghcr.io/zizmorcore/zizmor@sha256:...","osv":"ghcr.io/google/osv-scanner@sha256:...",
"conftest":"openpolicyagent/conftest@sha256:..."},"osv_cache":"/absolute/cache"}
Use actual immutable local registry references, never placeholders or latest.
All jobs run network=none, no target build or execution, using only the
original verified ordinary source manifest. The worker checks actual
version output and records image ID. Optional missing/failed adapters
remain visible as incomplete. Checkov and zizmor SARIF rows join the
ordinary comparison; Syft CycloneDX and OSV advisory projections stay
separate, not double-counted in Trivy. OPA/Conftest evaluates a trusted
summary and never approves compliance or modifies human decisions.
Raw companion artifact hashes are checked during downstream recovery.

Exact reviewed upstream release tags and license sources:
- https://github.com/anchore/syft/releases/tag/v1.57.2 (Apache-2.0)
- https://github.com/bridgecrewio/checkov/releases/tag/3.4.14 (Apache-2.0)
- https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1 (MIT)
- https://github.com/google/osv-scanner/releases/tag/v2.7.1 (Apache-2.0)
- https://github.com/open-policy-agent/conftest/releases/tag/v0.71.1 (Apache-2.0 LICENSE)
CLI documentation: https://oss.anchore.com/docs/reference/syft/cli/ ,
https://www.checkov.io/8.Outputs/SARIF.html ,
https://docs.zizmor.sh/usage/ ,
https://google.github.io/osv-scanner/usage/offline-mode/ ,
https://google.github.io/osv-scanner/output/ ,
https://www.conftest.dev/options/ .
The offline OSV layout is osv-scalibr/{PyPI,npm}/all.zip. No new image or
database download occurs during jobs. Only selected Python/npm manifests
are supported in this initial profile; no transitive/call analysis.
Repository ignore rules/config files are not staged by companion selection;
inline tool suppressions and incomplete manifest support remain limitations.
No live compatibility, parser accuracy or full scope claim until tested.
