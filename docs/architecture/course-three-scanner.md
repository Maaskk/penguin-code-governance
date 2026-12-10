# Three-analyzer review import

The VPS CodeQL 2.27.6 pilot completed database creation and analysis on six
unique Java files containing eight archived Semgrep/PMD locations. Its SARIF
contains six java/xss observations, zero exact-start matches and a scanner
diagnostic. Coverage remains incomplete. Import replays the immutable source
manifest, checks the exact SARIF hash and receipt, preserves warning/error
notifications, verifies source locations, and invokes the existing four-agent
review pipeline and portable review frontend. It does not rerun CodeQL,
publish findings, claim semantic equivalence, or treat unmatched findings
as false negatives. Original live reflection and historical evidence are
unchanged. This is public cohort integration, not a deployment or a general
CodeQL worker for private repositories.
