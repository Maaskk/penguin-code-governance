# Independent private PR admission check

The operator successfully ran the first real PR (#6) at dbfc12a: 14 new scanner invocations, exact base/head verified by two authenticated GitHub GETs, worker review_ready, private admission with durable currentness receipt, zero model calls and external writes. This is operator-provided execution evidence, not signed attestation or production approval.

Use benchmark.verify_private_pr against the quiescent local workspace and original sealed job. It independently reloads and validates the sealed artifacts, compares the historical dossier ID and bytes, report content bindings and IDs, both exact product receipts and historical GitHub currentness receipt identities/digests. It checks the database did not change; no new scan, GitHub read or write. Only counts, selected scope metadata, tool statuses and identities are printed. Human review is still required. The check is for trusted local evidence, not protection against an operator capable of replacing all evidence. Never upload raw private reports or artifacts. No requirement that a historical currentness receipt still be fresh today.

Actual PR #6 operator review ID: 575131dc74e4a43d10033aacd898dc70c49743a3c768f4598750d2ac1fe072f0. Ordinary and restricted reports stay separated; Gitleaks scope was only deploy/compose.yml. No repository-wide secret coverage or automatic closure.
