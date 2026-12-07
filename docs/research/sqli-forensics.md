# SQL injection development cohort forensics

Evidence ZIP verified against recorded scanner and policy hashes, all 100 source hashes and successful complete scan metadata. Labels are the uploaded pinned-cohort manifest, previously verified by the Mac audit. No independent upstream re-fetch in this source review.

## Shared misses

All 13 positive files missed by both rules have Spring JDBC template invocations omitted from the policies: batchUpdate (5), queryForObject (5), queryForMap (2), queryForRowSet (1). The 12 shared negative files also have Spring JDBC calls. A broad call inventory alone flags all 100 files, not an improved vulnerability classifier.

## Shared false positives

- 13 constant integer branch/ternary patterns: 00343, 00514, 00517, 00601, 01001, 01220, 01305, 01380, 01392, 01629, 01969, 02271, 02366.
- Four constant switch selectors: 00191, 00838, 01096, 01385.
- Six list index/removal patterns: 01098, 01303, 01310, 01879, 02185, 02267.
- One map overwrite: 02268.

These are source-observed mechanisms consistent with negative labels, not complete semantic proofs or verified explanations of scanner internals. Six additional taint misses: 00100, 00111, 00115, 00760 contain collection flows; 02449 and 02454 use SeparateClassRequest.getTheParameter, absent from source vocabulary. Other factors may contribute.

## Actual AST run

100 inputs, 75 JDBC-style call candidates, 25 framework-style call candidates, 31 constant conditions, 17 constant character selectors. All 13 shared positive misses and 12 shared negative misses have framework call candidates. Among 24 shared false positives, 13 have constant condition features and four have constant selector features. Positive files also have constant witnesses; presence of such a feature cannot justify dismissal.

SqlEvidence is parse-only, name-based call discovery without receiver type resolution, no call graph, collection modeling or final SQL taint analysis. Constant evaluation is deliberately narrow, local declarations and Java int operations/charAt, clears at unsupported statements. No complete Java type attribution, no path feasibility or semantic proof; possible name shadowing not resolved. Scope and manifest trusted from local caller; no target execution. Byte cap checked after subprocess output capture. Four JDK tests passed, actual inventory executed locally using uploaded source snapshot and file/hash-only input. No new SAST/model calls, accuracy score, production changes or blind evaluation. CLI reproduces inventory; not a security verdict.
