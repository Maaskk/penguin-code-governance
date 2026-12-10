# Public snapshot admission (course integration)

The 5d64e8d VPS receipt verified 22 observations, 14 groups, eight
disagreements, 12 CodeQL error notifications. Six CodeQL claims were not
individually queued; the snapshot now explicitly requires human review
for every group. No original evidence or finding identities change.

The local store admission is an explicit keyword-only opt-in for the
pinned public OWASP snapshot, with head-only scanner receipts rather
than a fabricated base scan. The existing PR admission path continues
to require base and head. The runner builds a new isolated SQLite
database, checks stored observations, diagnostics, idempotence and
repository scope isolation. It does not touch an existing deployed DB,
publish externally, start a server or verify production readiness.
The existing review UI displays diagnostics, source citation IDs and the
four-agent trace, and avoids obsolete team branding.

Run the existing benchmark.course_three_scanner command on the VPS.
The new output directory contains audit.db and the portable report.
No new model requests or scanner runs.
