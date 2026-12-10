# Workspace inventory compatibility

The 161f11c release gate passed 324 tests / 50 suites. The c21f283
continuation independently passed R3 136/136 across 16 suites on macOS
and verified 483 archived files. Real enrichment failed in inventory()
before receipt insertion. The allowlist omitted four tables created by
deploy/integration.py. Recognize only those exact additional names;
keep exact row comparison and reject unknown tables. Tighten SQLite
internal-name filtering to a literal prefix rather than LIKE wildcard.
Regression coverage includes populated integration rows, rejection of
unknown/missing tables and the actual deployment table constructors in
the sealed PR fixture. Actual local table names have not yet been
observed. No deployment files or active runtime changed. Two additional
platform tests, expected 326 / 50; execute fresh gate and real enrichment.

R3 platform preview staged as 8e27da0, based on 4e6ef6a. Exact 31
collaborator additions plus 3 bridge files; no existing platform blob replaced.
Independent archive acceptance target 142 tests across 17 suites, including six
admitted-intelligence bridge tests. Explicit optional cutoff, no implicit
historical migration, no component publication until catalog exit checks.
New runner remains unexecuted on the operator machine.
