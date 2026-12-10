# OSV archive discovery correction

At ac1ae2c the platform gate passed 327 tests in 50 suites, but recovery
stopped before the R3 test stage with ValueError during archive discovery.
The previous discovery recognized only the global bulk archive. The
CERT-FR importer also retains ecosystem-specific archives and receipts.
This revision binds exact archives by source-specific SHA-256, recognizes
both historical layouts, and exposes matched/missing source names and
candidate counts. Missing archives leave their records unknown; no
normalization is inferred from an empty legacy field. All source records
must match their own original digest and projection. No new downloads.
The recovery path now accepts multiple archives. Existing v1/v2 receipts
remain valid. New tests are pending execution; no production approval.
