# Product dependency follow-up v1

R3 accepted baseline: 329 platform tests, 152 intelligence tests, 20 actual
HTTP cases, 40 browser-rendered current/historical cases, zero page errors.
The new opt-in tool creates an A4 -> A3 bounded task plan from validated v2
receipts, compares exact native reported PURL and advisory identity across
admitted revisions, then returns a digest-bound A3 -> A4 response independently
recomputed by the verifier. No raw PURL, package name or source text is exposed.
The plan retains unresolved source follow-ups; no missing observation, changed
version, or range match can automatically close a vulnerability. Budget 20
per direction; ambiguous identity or incomplete capture remains unresolved.
Different version-bearing PURLs are deliberately not inferred to be identical.
No model, new scan, network, production state, or deployment changes. This
is a standalone opt-in experiment, not integrated default A3/A4 behavior.
