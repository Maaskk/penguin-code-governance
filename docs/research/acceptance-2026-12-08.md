# Consolidated acceptance record — 2026-12-08

User-provided Mac acceptance summary and terminal transcript for engine commit e27f66084253bd29c0be41dff9c0e4dccc2b8745, public BenchmarkJava cf1a3e951c25e07dee587d5d6f5474f22f81928c.

| Check | Offline | With --scan |
| --- | --- | --- |
| Python test modules | 56 | 56 |
| Python tests run | 301 | 301 |
| Python tests skipped | 0 | 0 |
| Passed acceptance steps | 78 | 78 |
| Failed | 0 | 0 |
| Blocked | 0 | 0 |
| Not requested | 4 | 3 |

Both returned offline_checks_passed. The second run's disjoint_sql step passed with --scan (the runner requires scanner_status=scored to exit zero). Raw numeric precision/recall/F1 not provided in the uploaded summary; must extract from its disjoint-sql/summary.json. All 301 tests passed in both runs. Dashboard DOM, historical pair, memory import, historical/current dispatch and resumes, digest/SQL roles and resumes, both delegation tool paths, receipts, adaptive feedback/resume and DefectDojo dry run passed. No new hosted calls or live DefectDojo imports in these runs. No production readiness or held-out hybrid accuracy claim.

This records observed results at the stated revision, not subsequent implementation. Do not rerun all suites just to retrieve existing output; use read-only handoff collector on the completed --scan run.
