# Legacy OSV withdrawal recovery

Accepted 70f7c52: 327/50 platform, 148/18 intelligence, 40 additional OSV
record evaluations selected but all unknown with invalid withdrawal dates.
The historical bulk importer uses an empty string for absent withdrawal.
The current strict R3 policy correctly rejects malformed timestamps.

Explicit opt-in archive recovery checks the archive digest against the
historical catalog source receipt, matches each selected record's canonical
digest against the importer-recorded digest, and removes an empty projected
withdrawal field only when the original record proves it was absent.
An explicitly empty or malformed original withdrawal remains unknown.
The catalog is read-only; original projection and raw source digest are
bound in the assessment provenance. No network or extraction.
Receipt selection metadata exposes only counts and archive digest.
The raw archive is a trusted local source, not cryptographic publisher
authentication. Actual archive availability and the new test results
remain pending. If the retained archive is absent, stop without normalization.
