# Frozen benchmark evaluation for the course defense

Independent re-computation from the archived SARIF at integration checkpoint
c982e55 and the public OWASP Benchmark label CSV at source commit
cf1a3e951c25e07dee587d5d6f5474f22f81928c confirms the 24-case development
cohort contains 12 designated CWE-328 positives and 12 negatives.
Each of the two custom digest rules flags the same six positive files:
TP 6, FP 0, FN 6, TN 12. Precision 100%, recall 50%, F1 66.67%, accuracy
75%. Their union does not improve file-level detection. Eight observations
per tool represent six unique files. The archived labels match the pinned
upstream CSV. These are development results for specific custom rules,
not estimates of full Semgrep or PMD effectiveness.

The six CodeQL XSS observations occur in the same six hash-designated
files. The designated hash labels cannot establish XSS truth or absence;
do not score those observations against CWE-328, call them false positives,
or combine them into the hash confusion matrix. CodeQL coverage remains
incomplete. No new scanner or model requests were made in this independent
recomputation.

Reproduce locally on the VPS using:
python -m benchmark.course_benchmark_evaluation ~/owasp-benchmark-java

The new Python runner and tests are supplied for reproducibility and
require execution acceptance. The independent recomputation used the
original scanner artifacts and upstream CSV via the repository interface,
not the new runner.
