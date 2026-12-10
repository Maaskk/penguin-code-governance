# R3 source-declared alias worker experiment

Accepted 06c60c0: platform 327/50, intelligence 146/18, 20 dependency
cases published through scoped in-process API. Both archived revisions have
10 unknown assessments each. Each has ten missing reviewed CPE mappings,
ten overlapping unsupported/invalid NVD diagnostics and ten unsupported
source projections. The earlier isolated R2 alias experiment established
range evidence with unknowns on 20 scanner advisories, but that does not
prove this current worker's result.

New explicit R3 alias mode retains exact records and accepts only indexed
one-hop OSV records that declare the exact scanner CVE, with no competing
CVE alias. Reject ambiguous, dangling, unconfirmed or unsupported records.
Bound records and preflight bytes, defer rather than truncate on budget
overflow. No transitive aliases, inferred CPE mapping or human decisions.
Source-state counts preserve unknown evidence even when aggregate is positive.
Optional selection metadata extends v2 while keeping existing v2 and v1
receipts valid. The workspace displays exact and accepted alias counts.

Acceptance rechecks the exact prior archived source and local receipt files,
matches the same report/catalog and case identities, compares outcomes and
publishes old v1, exact v2 and enriched v2 in a disposable scoped workspace.
Expected intelligence tests 148/18, platform 327/50. New outcome counts
remain unmeasured. Deployment payload changed: fresh actual HTTP Docker
acceptance still required; no production cutover.
