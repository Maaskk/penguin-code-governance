# Proposed release notes

Candidate for Subject 24. The backend adds an auditable four-stage review,
scoped named accounts, selected local SAST integrations, trusted sealed
PR admission and isolated deployment recovery. Public CI produces metadata
only. The classic workspace remains the fallback while frontend
integration is pending.

Release gates still require owner disposition for default-branch CI
containment, team VPS acceptance and private admission, Hamza R6/R7,
ScopeForge and browser acceptance against the combined candidate. The
team must approve source licensing and the final exact commit, image and
receipt manifest before a Git tag, release upload or production change.

Proposed tag after owner approval and gate closure: v0.1.0-rc.1.
