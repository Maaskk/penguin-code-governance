# Master product plan — R1

Status: proposed team baseline, 2026-12-08, against integration revision 37b1d3131195c63a2b0721e8812a37c0d7d6a866. This document supersedes fragmented NEXT priorities, not historical experiment protocols. Penguin is the team name. Assignment: Agent d'audit SAST orchestré multi-outils. Ossama owns engine/CI and integration contracts; Hamza owns application/frontend; joint approval of shared contracts and production rollout. No additional spend, no Mac inference, no unilateral main merge or production deployment.

## Product acceptance journey

Authorize a repository → receive or request a real scan of an immutable revision → retain scanner artifacts and coverage → normalize and correlate observations → investigate findings with source and vulnerability intelligence → produce attributed severity and compliance suggestions → human triage/assignment/remediation → verify the fix on a later revision → export and optionally synchronize with DefectDojo. Every UI state must distinguish scanner claims, independently verified facts, model suggestions, human decisions, missing coverage, failures and unavailable integrations. No fabricated activity, automatic false-positive closure or security certification. R1 is a single-team pilot.

## Architecture and responsibility

Repository/CI → A1 scanner orchestration → A2 evidence normalization/correlation → A3 severity and investigation → A4 compliance/reporting → human review and revision-linked remediation. Shared components: versioned tool registry, durable job store, scoped source evidence/memory, vulnerability knowledge catalog, provider gateway, access control, audit history. Agents are distinct bounded roles, not necessarily independent models. Deterministic tools remain usable without any LLM.

| Role | Existing building blocks | Required product capabilities |
|---|---|---|
| A1 Lanceur-Analyseurs | PR Semgrep/Bandit/Trivy vuln+IaC/CycloneDX, PMD benchmark, Gitleaks isolated smoke, scan receipts | scope plan, dispatch, policy/version capture, coverage/error handling, vetted broad rules, Java scan in product, secret-safe Gitleaks |
| A2 Déduplicateur | SARIF comparison, family/location grouping, Git source verification, ambiguity controls, SQL case selection | normalized taxonomy/package fields, fingerprint and Git-diff matching, AST correlation, cross-scanner evidence grouping, revision-aware memory |
| A3 Évaluateur-Sévérité | resource/flow verification, digest AST and SQL dependency/syntax investigation, claim agent, adaptive delegation | CWE/CVE/OSV lookup, CVSS attribution, KEV/EPSS, package identity, bounded data-flow/priority analysis, explicit unknowns |
| A4 Rédacteur-ASVS | narrow hash ASVS association, Markdown/SARIF exports, human review questions and decisions | versioned ASVS mapping, remediation suggestions, policy evaluation, revision-linked verification, JSON/Markdown/SARIF/PDF reporting, DefectDojo export/reconciliation |
| Shared runtime | durable workflows, source citations, memory, receipt admission, hosted budget | typed registry and actual dispatch, job lifecycle, role permissions, provider health/usage, event stream and human feedback |

Tool contract: stable ID/version, authorized role, typed input/output, repository+commit scope, dependency availability, timeout/resource/token cap, data/network policy, actual invocation receipt and failure status. Never equate shared CWE or shared line with confirmed duplicate. Models cannot generate trusted evidence, arbitrary CVEs/CVSS or final vulnerability verdicts.

## Work packages and completion gates

Status legend: implemented means code exists; verified means a specific recorded execution passed; partial means remaining functional work. A package is not done until its exit criteria pass. Proposed routes are design targets to coordinate with Hamza.

| ID | Work package | Current state | Concrete deliverables and exit gate |
|---|---|---|---|
| P0 | Unified contracts and registry | partial | schemas for repository/revision, run, observation, finding, advisory, package, investigation, citation, invocation, decision, review, compliance mapping, export; role tool registry; malformed/cross-scope input rejected; existing receipt APIs compatible |
| P1 | Vulnerability intelligence | missing general catalog | versioned MITRE CWE and OWASP ASVS local snapshots, CVE/NVD and OSV adapters, CISA KEV and dated EPSS enrichment, source+freshness+hash metadata, offline cache and unknown status; search by ID/text with pagination; no fabricated mappings |
| P2 | Scan orchestration | partial | base/head trusted policy, broader Semgrep rules with positive/negative fixtures, Python and Java product paths, Trivy/SBOM, secret-safe Gitleaks; supported-language/tool matrix; optional OSV-Scanner, CodeQL if licensed, Checkov/Zizmor based on measured need; actual PR with failure and fix demonstration |
| P3 | Finding normalization | partial | preserve scanner-reported CWE/CVE/CVSS with provenance, package purl/version/advisory identities, raw receipt and revision-bound occurrence; correlation tests for overlap/ambiguity/changed lines; no loss of observations; exact identity for dependency findings |
| P4 | Four-role product runtime | partial | typed tools for A1–A4, persistent jobs, tool invocation/decision events, scoped evidence and memory; real end-to-end scan→review without LLM; bounded hosted decision when permitted; no fake traces, retries of uncertain effects or hidden model fallback; resume verifies no new work |
| P5 | Provider gateway | partial | Groq, OpenRouter, Gemini, Alibaba, optional VPS Ollama; server-side secret references, metadata vs inference status, explicit allowed model by role, cost/rate/token caps and durable usage receipts; public synthetic test for eligible free routes; no secrets in browser/Git/logs; no inference on private code without separate approved data policy |
| P6 | Compliance and lifecycle | partial | official ASVS version, evidence-qualified mappings and unknown applicability, human status/priority/assignment/notes, remediation and revision-linked rescan, policy result separate from scanner/LLM verdict, reproducible export |
| P7 | Application integration | partial | Hamza screens for repositories, scans, inventory, investigations, agents, pipelines, compliance, reports, providers, settings; real scoped API data, pagination, empty/failed/blocked states, desktop/mobile accessibility and end-to-end workflow |
| P8 | DefectDojo interoperability | offline verified adapter | disposable authorized instance, explicit product/engagement/test preflight, import/reimport readback, durable outbox and uncertain-response handling, no auto closure/reactivation, no unrelated destination writes; disabled until real acceptance |
| P9 | Release operations | existing old deployment | immutable version manifest, staged single-team deploy, backup and actual restore, access revocation, resource check, rollback, real PR-to-dashboard acceptance and team sign-off |
| P10 | Scientific results | existing verified research | freeze 240 SQL cases and digest/Juliet results, preserve model abstentions and actual metrics; report limits honestly; no new SQL or small-model experiments without separate research question |

## Data and source boundaries

CWE is a weakness class; CVE is a published vulnerability ID; OSV advisories and affected packages/versions have their own identities; CVSS is an attributed score/vector/version, not a model guess; KEV is catalog membership; EPSS is a dated probability, not proof of local exploitation; ASVS is a verification requirement. Catalog lookup never implies applicability to a finding. Preserve source disagreements; absent is unknown, not safe. Source feeds must be parsed as untrusted data, bounded, cached and versioned; never send proprietary source to public services. For dependency lookups send only approved minimal package/advisory identifiers. No full-catalog ingestion claim before actual snapshot import and count verification.

Primary sources for implementation verification: https://cwe.mitre.org/data/downloads.html ; https://nvd.nist.gov/developers/vulnerabilities ; https://osv.dev/ ; https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; https://www.first.org/epss/ ; https://www.first.org/cvss/ ; https://owasp.org/www-project-application-security-verification-standard/ . Verify current API/schema, license, rate and offline usage terms during implementation. Avoid inventing ASVS crosswalks.

## API contracts to coordinate

Existing /api/runs, /api/report, /api/workspace/... remain compatible. Proposed: /api/catalog/{weaknesses,advisories,requirements,sources}; /api/repositories and /api/repositories/{id}/scans; /api/jobs/{id}; /api/findings and /api/findings/{id}/investigations; /api/investigations/{id}; /api/agents/tools; /api/providers and /api/providers/usage; /api/remediations; /api/reports; /api/integrations/defectdojo. Each requires repository authorization where applicable, bounded input/output, stable errors, pagination, exact revision, contract tests and secret redaction. Provider status must never return API keys or allow arbitrary URL proxying. Do not store provider secrets in Git or frontend environment.

## Batch sequence and dependencies

B1 foundation (P0, P1, P3): versioned taxonomy/advisory normalization, initial source-backed catalog ingestion, query API and real scanner metadata fixtures. Exit: actual catalog snapshot counts and attribution, normalized real scanner report, scoped API tests; avoid pretending a hand-curated top list is full CWE/CVE coverage.

B2 pipeline (P2, P3): trusted broader policies and safe adapters, real PR scans and SBOM/dependency metadata; include coverage failures and fix regression. B1 contract required.

B3 runtime and gateway (P4, P5): connect all role tools to same durable finding workflow, provider registry and health/budget; validate each permitted provider with one public synthetic request, not unrestricted paid fallback. Model access is optional, deterministic path mandatory. B1/B2 required for full product workflow.

B4 application and governance (P6, P7): shared DTO review with Hamza, real integrated UI journey and human review/remediation/reporting. B1–B3 contracts required.

B5 integration/release (P8, P9): isolated DefectDojo acceptance when approved and capacity available; staged release, restore, end-to-end workflow and joint approval. P10 evidence retained throughout.

Use large coherent batches, one consolidated acceptance command per batch, no full regression after documentation-only changes. No progress percentage without a defined denominator. Update status from actual evidence, with commit, artifact, tests, blockers and next action. Do not declare a package complete because a unit test or model request passed. Optional future work: graph-based analysis, policy-as-code, provenance/attestation, threat modeling, richer semantic retrieval, additional scanners. Evaluate by user value and resource cost; not blockers to R1 unless agreed.

## Provider acceptance and current resource facts

Groq real inference previously verified, four requests 705 tokens. All four provider metadata checks returned HTTP 200 in latest operator log (OpenRouter zero-limit, Gemini, Groq, Alibaba new workspace key). OpenRouter and Gemini generation unverified. Alibaba generation disabled until free-only quota and expiration confirmed; reset exposed Alibaba key, then recheck. OpenRouter use dedicated project key with $0 spending cap initially, exact :free model, max_price=0 and no paid fallback. Free-model request allowance is distinct from credits; if the key blocks free inference, diagnose error before increasing cap. No auto top-up. https://openrouter.ai/collections/free-models/ . API keys stay in environment or server-side secret store.

VPS: 4 CPUs, 7.8 GiB RAM, approximately 3 GiB available at last inventory, no swap, 28 GB free, existing dashboard HTTP 200. Ollama 0.12.6 and 0.5B model running, 1.5B weights in separate VPS cache. Latest comparison: 4 completed, 6 local decisions, 2 tool executions, zero citations, 1116 tokens, zero hosted calls. No further local model comparisons for R1. No persistent DefectDojo deployment without capacity approval. Gitleaks synthetic live check passed. Latest single full regression b038c47: 347 tests, 86 checks; subsequent focused checks are not a single full current-revision run. Comparison runner emitted SyntaxWarning for break in finally; address during next relevant runtime code change, not another inference rerun.

### OpenRouter decision

Reuse the existing zero-limit key; no new key or credits required for discovery. Discover all explicitly free text model IDs with zero advertised charges through the public model catalog. Record supported tool/structured-output capabilities; catalog presence is not inference or data-policy eligibility. Select specific eligible models per role under a shared quota, no indiscriminate calls across the catalog. Keep existing request budget, no paid fallback and no private source transfer. Current diagnostic adds read-only catalog discovery; full routing and shared production usage limits remain B3 work. Free-model listing can change; verify before inference. Account free variants share published rate limits (https://openrouter.ai/pricing). No new generation or cost incurred.

## B1 acceptance and B2 foundation extension

075a7ee passed 47 focused tests and all seven downloads. Real catalog: 3148 entries, 984 CWE, 345 ASVS, 1815 KEV, 1 NVD, 1 EPSS, 2 OSV. The 125 historical SQL observations had no explicit taxonomy metadata. User wants comprehensive public vulnerability knowledge, so import the pinned official CVE Program daily baseline in addition to the B1 catalog; retain rejected records separately. NVD bulk enrichment and incremental refresh remain a further package, not claimed by the CVE List mirror. Expand trusted product Semgrep policy from 5 to 16 rules, 13 mapped review rules, synthetic positive/negative scan validation. Do not modify frozen research rules. No more separate API usage approval questions: user approved four provider integrations, subject to existing zero-spend and data-scope constraints. Catalog and scanner work first; shared provider dispatch B3.

## Accepted B2 foundation and frontend quality track

bb3986c verified: 25/25 focused tests, full pinned CVE List daily archive 440277 records, of which 420798 published and 19479 rejected; 600121344-byte database; 13 expected mapped scanner rules detected in synthetic positive fixtures, zero corrected-fixture alerts, nine distinct CWEs. No claim of complete worldwide vulnerability coverage or general detection recall. Preserve snapshot 87b46218b80a615cb10ad78d33315dd80af7d269dc5fb97a3724c3c030af7002.

Public intelligence next: full NVD 2.0 bulk CVE enrichment (yearly and modified feeds; verify upstream META digests), CPE dictionary/match criteria, daily FIRST EPSS CSV, MITRE CAPEC 3.9 XML, OSV bulk ecosystem exports for supported ecosystems then expand; preserve per-source record identities, dates, aliases, rejected/withdrawn status, package/range semantics and licensing. Count unique published CVE IDs separately from source records. Incremental refresh via atomic new snapshot; keep previous database. Query performance and disk budget before VPS provisioning. Upstream: https://nvd.nist.gov/vuln/data-feeds ; https://www.first.org/epss/data.html ; https://capec.mitre.org/data/downloads.html ; https://google.github.io/osv.dev/data/ . These imports are not yet implemented by this checkpoint.

Hamza React b03f5dd is three commits ahead and 36 behind bb3986c (branch comparison at review). Actual screenshot and code inspected; preserve functional work, visual quality insufficient for desired product. Separate redesign candidate ossama/r1-design-review at de018c9d3d19b8cabf7f6ac563f337a3f6d84801 introduces project-specific Codex skill, design contract, grouped navigation, work queue, source-first investigation, visual semantics and verified-source screenshot capture. No build or visual acceptance yet. Review isolated preview, then reconcile overlapping backend files with Hamza, preserving new catalog and receipt routes. No changes to Hamza branch, no production rollout. B2 scanner work and B3 shared runtime remain mandatory.

### B2 dependency integration checkpoint

Native Trivy JSON scan now feeds SARIF conversion and a separate revision-bound dependency inventory; CycloneDX components, package PURLs/versions/fixed-version suggestions, scanner-reported CVEs/CWEs/CVSS source metrics, and unique exact-PURL candidate links are retained. Independent bundle verification recomputes inventory and comparison states; store preserves validated projection and named-account repository-scoped GET /api/runs/{key}/dependencies provides paginated component/vulnerability/link views. This is not installed-version applicability verification or finding-ID linkage. CI still uses base branch policy until coordinated merge. New acceptance: bash scripts/product_b2_dependencies.sh --live-trivy (public image/DB acquisition allowed; isolated authored manifests only; no private source, model calls, paid services, VPS writes). New tests and actual Trivy path pending operator execution. Secret-safe changed-file integration (including restricted source handling), Java scanner product path, bulk intelligence enrichment and B3 runtime remain open. Frontend paused while Codex unavailable; no change to Hamza or design branch.

### B2 scanner continuation

911b0ec accepted 33 focused tests, 2 SBOM components, 10 CVE observations/10 exact-PURL candidate links, complete Trivy/IaC and independent bundle verification. Product Java PMD path and restricted selected-file Gitleaks pair added; live gate pending. PMD copies prior single weak-digest policy, not broad Java rule coverage. Gitleaks intentionally separate from automatic PR publication because unrelated scanner raw artifacts can include source text. Known candidate source/assist restricted across same-revision reports. Next: bulk NVD/EPSS/CAPEC/CPE/OSV and shared A1–A4 runtime/provider gateway; frontend and Codex remain paused.

### B2 bulk intelligence continuation

Validated dd19700: 40 focused tests, two PMD and two restricted Gitleaks actual runs, expected observations and verified bundles. Bulk import now implemented for 25 NVD annual feeds (2002–2026), full OSV export, daily EPSS and CAPEC 3.9; new immutable catalog from existing CVE snapshot, source-specific transactions, NVD META verification, raw archive retention, indexed OSV alias and CAPEC/CWE relationships. New bulk run not yet validated. CPE dictionary and match feed ingestion still separate pending confirmed archive format and storage budget; NVD applicability configurations retained within projection limit, no version-matching verdict. No full worldwide coverage claim. B3 unified agent/provider runtime next; no frontend, VPS or Codex work.

### ANSSI / CERT-FR extension

Official French public advisory and alert API, OpenAPI https://cert.cyber.gouv.fr/openapi.json. Import entire returned indexes and default 200 recent avis + 100 recent alertes detail, configurable, explicit CVE links, French summaries, affected products, risks and original URLs. No keys, local model calls or private data. Source metadata distinguishes index-only, captured and failed details; no complete detail coverage claim. Added catalog search, exact and related endpoints and finding intelligence. ANSSI guides and ReCyF separate future governance import. OSV global archive exceeds safety member limit; add optional bounded per-ecosystem archives (PyPI, npm, Maven etc.) without claiming full global coverage. Preserve accepted partial bulk snapshot and raw downloads. B3 next after this gate; no frontend work.
