# R3 browser acceptance

Accepted 5a8b8e4: 329/50 current platform, 152/18 historical worker,
three actual HTTP probes and one image, 20 dependency cases. The next
gate checks the exact unchanged deployment payload on a disposable
loopback server using the existing Node/Playwright harness. No build,
model, new scanner, external publication or raw source export.

The new browser scenario uses accepted synthetic reports, three receipt
generations per revision, and named scoped users. It checks lazy receipt
loading, 10 current and 10 historical cases per revision, 18 source matches
and 22 unknowns per revision, archive recovery counts, human-review
wording, links, mobile width and cross-scope denial. It retains a private
mobile screenshot and browser log; no production state is used.
This is a browser test of the host-served exact accepted code, not a
browser attached to the Docker network. Browser test dependencies must
already be installed; no automatic downloads.

Browser failures now report a bounded fixed-category diagnostic and the last
completed/entered browser stage; raw subprocess logs remain private. A missing
Playwright module, missing browser executable, launch error, timeout, assertion
failure and unsupported JavaScript are distinguished when the log contains a
recognized marker. No acceptance assertion is relaxed.
