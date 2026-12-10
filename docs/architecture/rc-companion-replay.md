# Retained companion acceptance, 2026-12-10

Operator 4d3c37e prepared all five exact image references; downloaded PyPI
archive 38,630,413 bytes SHA256 20e88afd12e0eb8e8432600303a9423277a19020916c17a201b61fedcac5bb5b.
Zizmor base 0/head 2, complete; OSV 1 package, 20 advisory records;
Conftest deny, historical Syft and OTel verified. Checkov base 0/head 2
but outside_input_scope. Upstream Checkov Record._determine_repo_file_path
uses cwd-relative absolute source path, so SARIF path is not necessarily
relative to /src. Re-admit only if its URI, rule, line and native report
match a unique exact /src/ path in the staged manifest. No suffix search.
No general path relaxation. Exact raw URI on this machine not yet observed.

New offline replay independently verifies retained original and retry
artifacts and source manifest before reprocessing. Original reports
unchanged. Raw OSV observations retained; alias components counted
separately, not 20 distinct vulnerabilities. No additional scans or
new policy decision; earlier Conftest result applies to old input.
Acceptance of mapping requires local replay; no merge yet.
