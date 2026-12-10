# Configuration-aware recovery: retrospective comparison

The 2e5b6a9 operator receipt confirms the original 24-case metrics
(TP=6, FP=0, FN=6, TN=12). Inspection of the six missed positive files
at the pinned OWASP commit shows a Properties read of hashAlg1 followed
by MessageDigest.getInstance(algorithm). The pinned resource sets
hashAlg1=MD5 and hashAlg2=SHA-256. The archived binding artifact includes
ten distinct cohort files: six weak candidates and four outside the weak
list. These are source/archival observations, not fresh verifier results.

The runner replays all ten rows selected by cohort identity (not labels),
checks immutable resource claims and parse-only Java flow through the
existing verifiers, and scores baseline, configuration-only and hybrid
candidate sets on all 24 cases. A configuration candidate is promoted to
the review queue only when both verifiers support it and citations exist.
Unknown and contradicted claims are retained. No new SAST runs or inference.

The maximum anticipated recovery is all six baseline misses with no
additional false positives, conditional on successful verification. Do
not report 100% metrics until the runner executes. Even then, this is a
retrospective public development result using archived candidate discovery,
not a fresh end-to-end scanner evaluation or independent holdout. No
security or ASVS approval follows from it.

Run:
python -m unittest discover -s tests -p test_course_hash_recovery.py -v
python -m benchmark.course_hash_recovery ~/owasp-benchmark-java

Only benchmark files are added; no changes to the product, frontend,
provider gateway or Hamza's modules.
