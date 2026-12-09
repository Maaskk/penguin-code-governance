# Next release milestone — 2026-12-09

Accepted operational 3fe38f3: 111 tests/23 suites, 24 scanner invocations, seven stages, four workspace publications.

Accepted private PR gate cfe7e5d: 126 tests/26 suites, zero skipped, 15 fresh scans, four stages, 12 ordinary review cases, scoped atomic admission, replay with zero new scans and three accepted synthetic DefectDojo dry-run exports. Operator evidence: product-pr-gr2_u74k/summary.json. Restricted Gitleaks comparison incomplete; remote PR currentness not checked; workspace tested in-process. No remote DefectDojo reads/writes, model calls or production approval.

Frontend/design paused by user direction. Parallel engineering:
- Hamza: new hamza/r1-intelligence branch from accepted cfe7e5d. CPE dictionary and match feed ingestion, evidence-qualified dependency applicability, then intelligence coverage expansion. Own catalog/ingestion-specific code and tests.
- Ossama: integration/r1-platform operational release track. Selected secret coverage semantics, trusted GitHub remote identity/admission, CI, disposable authorized DefectDojo acceptance and release operations. Avoid Hamza-owned intelligence changes.

See docs/MASTER_PRODUCT_PLAN.md for scope, shared contracts and acceptance criteria. Preserve existing UI branches; no force pushes, main merge, paid calls, production deployment or VPS modifications without authorization. Each batch needs a consolidated acceptance command and recorded results. Existing PR gate: bash scripts/product_pr.sh --live-pr. No need to repeat accepted gate solely for documentation changes.

DefectDojo scope: exact accepted synthetic artifacts only, explicit destination verification, durable outbox and read-only reconciliation; actual remote acceptance pending. See docs/architecture/product-dojo.md.

Operational continuation: optional read-only GitHub currentness guard before private local admission; matches exact sealed PR identity against live REST, rejects stale/fork/closed/draft changes, bounded response, no redirect or external write. Check receipt separate from historical stored dossier. Accepted offline a0ac787: 133 tests / 27 suites, zero skipped; three exact export dry runs verified. Operator evidence product-pr-5_bq9zgg/summary.json. Real remote verification and secret coverage/DefectDojo/release remain open. Frontend stays paused.

Selected secret scope execution: new PR dossiers conditionally include metadata-only per-side execution, selected present/absent/added/deleted counts and reported observations; independently validate excluded paths, SARIF count and scope, no fabricated absent-side evidence. Old dossiers reconstruct unchanged. Fresh synthetic PR uses the explicit fixture-only marker rule and requires one detected restricted observation and no marker in JSON or ZIP members; generic Gitleaks comparison remains incomplete, no automatic closure or repository-wide clean claim. New 28-suite live gate pending. Real remote and live DefectDojo acceptance remain open.

Independent live REST probe available via python -m app.pr_remote with exact expected repo/PR ID, repository ID, base tip, head and draft status. One authorized GET, stale-head rejection against the same live response, no scans/admission/writes. Requires existing read credential for private repo. Probe and updated 28-suite gate pending operator execution.
