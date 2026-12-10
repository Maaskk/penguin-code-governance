# RC service and full-suite CI corrections

Run 48643521028: both focused suites 77/77. Initial broader dashboard
run 48643531535 had 16 errors, one skip: missing packageurl/packaging
(and associated imports), and frozen historical Git object unavailable
in the shallow checkout. Use pinned course/intelligence/telemetry
requirements and full checkout, keep credentials out of the worktree.

Run 48643991815: real Docker API became reachable but httpx client
context was reopened, causing RuntimeError before job admission. Close
the already-open client instead. Dependency-Track internal Docker
network did not publish the requested host port. Keep the network
internal, remove host port publishing entirely and run a bounded
ephemeral Python client sharing the new service network namespace.
Only the three trusted synthetic fixture/stdlib helper files are mounted
read-only. Real HTTP still uses 127.0.0.1:8080; no external target,
host port or production credentials. All named resources are disposable.

No new scanner benchmark or manual Mac execution is necessary for these
checks. Do not mark the new live service profiles accepted until CI
returns their receipts. I12 ScopeForge and Hamza's MCP/Code as Action
remain unresolved; no frontend redesign or production deployment.
