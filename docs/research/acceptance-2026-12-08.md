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

Both returned offline_checks_passed. The second run's disjoint_sql step passed with --scan (the runner requires scanner_status=scored to exit zero). The subsequent user-provided handoff contains the measured scanner scores below. All 301 tests passed in both runs. Dashboard DOM, historical pair, memory import, historical/current dispatch and resumes, digest/SQL roles and resumes, both delegation tool paths, receipts, adaptive feedback/resume and DefectDojo dry run passed. No new hosted calls or live DefectDojo imports in these runs. No production readiness or held-out hybrid accuracy claim.

This records observed results at the stated revision, not subsequent implementation. Do not rerun all suites just to retrieve existing output; use read-only handoff collector on the completed --scan run.

## Handoff readback and consumer validation

At 8e191fccdecbd9fd51f59933582083a6cdc6eb01 the user ran eight consumer tests successfully (0 skipped) and collected the prior --scan acceptance result. This is 301 + 8 successful tests at two revisions, not one 309-test suite. Handoff SHA-256 a350622ae12e3061e9e17e1bef573f43a9752afd5e72689b3a62df3b2b1e77e4. The 40-case disjoint cohort has 20 positives and 20 negatives. Scanner artifact SHA-256 b06de52695b1c692cf33b6323ac22624b8ccdc0f6b06b46d364e06d227656aff.

| Rule | TP | FP | FN | TN | Precision | Recall | F1 | Accuracy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sqli-sink-control | 13 | 12 | 7 | 8 | .520 | .650 | .577778 | .525 |
| sqli-request-taint | 10 | 6 | 10 | 14 | .625 | .500 | .555556 | .600 |

The taint rule has six fewer false positives and three fewer true positives in aggregate. No paired overlap matrix was included for this cohort. Inventory: 25 JDBC calls, 15 framework calls, 11 constant conditions, nine constant character selectors, three local may-dependency witnesses. These witnesses are not vulnerability labels or independent classifier predictions. No hybrid F1 claim. Do not tune on this cohort and call it unseen afterward.

Real local delegation: BenchmarkTest00769.java line 58, dependency witness count 1, argument shape identifier, adaptive two tools executed, four unique citations, human review required. Both receipt envelopes validated. No new hosted call in this acceptance. Remaining live gates: explicitly authorized multi-tool model decision, live DefectDojo disposable-instance validation, coordinated application integration, release approval.
