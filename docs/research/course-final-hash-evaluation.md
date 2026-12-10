# Final hash evaluation acceptance

Operator at a925beb: five tests passed; all ten configuration bindings
independently supported; six additional weak candidates and four outside
the weak list. Original 24-case union TP6 FP0 FN6 TN12; hybrid TP12 FP0
FN0 TN12. No new SAST scans, models or target execution. These are verified
retrospective candidate-level file classifications, not a general
vulnerability detector accuracy claim.

The existing archived full snapshot already covers 236 hash cases (129
positive, 107 negative): union TP89 FP0 FN40 TN107; archived configuration
union TP129 FP0 FN0 TN107. Do not repeat that experiment as new evidence.

The final fresh evaluator uses the existing local discovery and configuration
verification engines on all 236 pinned hash files, in bounded batches of
24, separately reporting the 212 outside the original 24. The cohort
membership comes from the public category metadata; the tools receive
only source paths, not vulnerability labels. The comparator is the pinned
full-snapshot archived SARIF, not newly executed scanners. Unknown evidence
is retained, and incomplete batches fail rather than silently produce a
complete result. No new product modules or frontend changes. This remains
a public development population, not a blinded holdout.

Run on the VPS with the existing Python environment:
python -m unittest discover -s tests -p test_course_full_hash_evaluation.py -v
python -m benchmark.course_full_hash_evaluation ~/owasp-benchmark-java --output NEW.json

New runner and tests require execution acceptance.
