# Recovery branch B01/B02

Based on Codex d79cdb7 and the operator-provided local recovery archive.
Reconstruct the four unfinished source changes, preserve the original dirty
worktree, and review separately. Added strict registry validation,
no-follow private file opening, duplicate-key rejection, case-collision
checks, enrollment hash binding at investigation, local-only enrolled
scans, offline API default, Python 3.10 test compatibility and targeted
registry tests. Existing public hosted mode remains explicit opt-in.
An absent applicable file set is incomplete, not clean. No changes to
frontend, production services, existing Codex branch, or Hamza work.

Pending: actual unit and HTTP worker acceptance, real synthetic base/head
scan, registry-change recovery acceptance, general integration of Trivy
and restricted Gitleaks. The registry permits selected Java/Python files,
not whole-repository coverage. Secret scope requires operator review;
prior known secret candidates alone cannot prove a file has no secrets.
No new scanner or model calls were made while authoring.
