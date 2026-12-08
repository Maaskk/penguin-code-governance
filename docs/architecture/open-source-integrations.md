# Open-source ecosystem roadmap

User approved adding DefectDojo and complementary open-source projects without abandoning the original agentic AppSec vision, premium custom React/TypeScript frontend or four-provider zero-spend policy. Proposed architecture, not deployed functionality.

## Priority and role

P0 remains the professor's SAST orchestration, independent evidence, four meaningful roles, evaluation and integrated product. Do not delay this for service sprawl.

P1: optional DefectDojo Open Source (BSD-3-Clause) adapter. Its API v2 supports import and reimport; use supported parsers, no Pro connectors or universal importer assumptions. Keep our platform authoritative for raw observations, exact revision, evidence, agent/human decisions and release gate. DefectDojo is the external vulnerability lifecycle interoperability target, not a second authoritative gate. Bind explicit product/engagement/test identifiers to a repository, branch, scanner and policy. Separate PR tests from main recurring scans. Default close_old_findings=false, auto_create_context=false. Require complete, current, same-scope scan and independently verified remediation before proposing closure. Never interpret a missing alert or failed import as fixed. Record external IDs, artifact hash, operation, status and response receipt in an outbox; reconcile ambiguous remote outcomes before retry, not exactly-once claims. Initially one-way publication; read-only reconciliation later, explicit human policy for conflicting lifecycle changes. Scoped credentials only on server, pinned HTTPS/private endpoint, no arbitrary user-supplied network destination. Original findings/citations remain accessible even when external dedup differs. Compare duplicate quality, reviewer time, closure safety and sync reliability. No licensing-cost requirement on DefectDojo Pro.

P1: existing Semgrep CE, Bandit, PMD; evaluate SpotBugs/FindSecBugs and language-specific scanners, CodeQL only where licensing permits. Trivy existing supply-chain foundation; add Gitleaks with redacted secret evidence, OSV-Scanner for dependency comparison, Syft only if inventory coverage adds value. CycloneDX SBOM bound to artifact digest. Checkov and Zizmor for infrastructure and CI configuration. Prefer CLI workers over persistent services, pinned versions/rules, sandbox and bounded execution, preserve raw artifacts and normalized provenance. Check actual licenses/terms before redistribution.

P2: OWASP Dependency-Track optional service for continuous CycloneDX inventory and component monitoring. Bind project/version/commit/artifact; ingest vulnerability and license observations as evidence, not proof of reachability. Reconcile overlap with Trivy/OSV and DefectDojo rather than double-count. VEX decisions require authorized review. OPA/Conftest optional deterministic policy evaluation with versioned policy and tested fail-closed behavior. Cosign/in-toto for artifact-bound attestations; signature proves provenance under trust assumptions, not correctness. Start with existing policy engine before adding OPA.

P3: ZAP passive baseline against explicitly authorized disposable staging targets, scoped active testing only with separate authorization and limits. ScopeForge remains optional external-assessment extension, not core. Consider OpenTelemetry instrumentation and local metrics before Grafana or other long-running services. No paid hosted tools, no new VPS without explicit approval.

## Frontend

Hamza's current HTML workspace is a functional reference, not visual completion. Dedicated Integrations page (connection health, scope, last successful import, outbox/reconciliation, failures, disabled states, external record links); Findings lifecycle and evidence comparison; Inventory SBOM and affected releases; Pipeline and Policies views with deterministic gate status; Research Lab tool comparison. Keep external products behind adapters and our own premium UI. No iframe of a third-party dashboard, no invented live integrations, no raw tokens in browser.

## Deployment and acceptance

DefectDojo and Dependency-Track are optional self-hosted Compose profiles. Measure existing VPS RAM, CPU, disk and load before enabling. Run local disposable instances first; if insufficient capacity keep disabled, no additional spend. Pin versions/images, backups/restore, internal access, secrets, least privilege, retention and upgrade procedures. Verify actual installation requirements and license at implementation time. All providers retained: Alibaba native generation blocked until free quota and stop-on-exhaust verified; Gemini and OpenRouter authenticated, Groq live decision verified. No external inference for adapters. Do not expose private source or secrets to free model routes.

Acceptance: actual import of archived public scanner report, correct scope mapping, repeated reimport with no unintended duplicate/closure, simulated timeout/restart and reconciliation, stale/missing scan tests, auth cross-repo denial, correct link/display in custom UI, no budget or performance regressions. Independent source evidence and human approval must remain required. Benchmark DefectDojo native dedup against our own separately; not a replacement for research or genuine agents.

## Primary resources

- https://github.com/DefectDojo/django-DefectDojo
- https://docs.defectdojo.com/automation/api/api-v2-docs/
- https://docs.defectdojo.com/import_data/import_scan_files/api_pipeline_modelling/
- https://docs.defectdojo.com/triage_findings/finding_deduplication/avoid_excess_duplicates/
- https://docs.defectdojo.com/get_started/open_source/running-in-production/
- https://owasp.org/projects/dependency-track
- https://owasp.org/projects/cyclonedx
- https://github.com/anchore/syft
- https://github.com/aquasecurity/trivy
- https://github.com/gitleaks/gitleaks
- https://github.com/google/osv-scanner
- https://github.com/bridgecrewio/checkov
- https://github.com/zizmorcore/zizmor
- https://github.com/open-policy-agent/opa
- https://github.com/sigstore/cosign
- https://github.com/zaproxy/zaproxy

These are candidates, not installed tools or verified live integrations.
