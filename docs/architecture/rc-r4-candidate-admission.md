# Independent R4 candidate admission and service checkpoint

Run 48644560143: both focused regressions passed (77 tests per environment).
Run 48644560185 deployment job 149502958279: verified_container_restart;
actual loopback HTTP, host offline worker and persisted state/review after
replacement. No live scans or VPS deployment in this test. Dependency-Track
service reached healthy state but the no-capabilities client received
Permission denied on /src/runner.py. Run the helper as the runner's UID/GID
instead of relaxing private directory permissions. No published port.

Hamza R4 PR #10 exact head bcf268672e0bc7a397f187459db65cfce815d2e7:
the twelve additive source/test/interface files listed in this commit
are copied by exact Git blob into the isolated RC review branch. Checked
that none existed on the RC. No earlier R3 implementation or tests
overwritten. Same R3 policy version; full compatibility is tested in CI.
The original R4 acceptance runner requires its historical exact R3 base
and is not imported as if it were a combined-platform acceptance.
Original R4 handover and all PRs remain available, unmerged. Credit:
Hamza implemented these modules; RC candidate admission is independent.

R4 provides offline coverage/conflict, feed preflight and A3/A4 guidance
contracts, not actual MCP, Code as Action, live-feed freshness or runtime
integration. Do not claim those until verified. ScopeForge project search
found multiple unrelated names and no exact repository under Maaskk;
the actual interface remains unspecified. No new frontend work.
