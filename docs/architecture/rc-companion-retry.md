# Companion retry after actual operator acceptance

9512358, operator Mac, evidence rc-batch.7xX04mQn: 64/64 regression tests,
16 real core scanner invocations, 15 ordinary observations, 14 groups,
one restricted observation, authenticated review and scope checks, Syft
captured, Conftest evaluated, four actual OTel spans. Overall failed:
Checkov incomplete, Zizmor image unavailable, OSV database URLError.
No claims of complete Gitleaks coverage or hosted worker acceptance.

Upstream exact fixes: Checkov 3.4.14 runner_registry writes SARIF and JSON
to explicitly named files (native summary detects parsing errors and
suppression); default driver is Bridgecrew, so set custom-tool-name.
Zizmor v1.33.1 release-docker.yml publishes raw release-version 1.33.1.
OSV v2.7.1 docs/offline-mode.md confirms existing URL and cache layout.
Use system curl with normal TLS trust, bounded download and atomic
completion; actual cause of earlier URLError unknown. No insecure TLS.
New retry reads original synthetic artifact receipts/trace and validates
source and artifact identity before executing only failed companions
and policy check; no repeated successful core scans. Historical Syft and
OTel remain separately attributed. No production merge or deployment.
