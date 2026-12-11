# Independent evaluation protocol

The prior OWASP and Juliet results are development evidence and stay
frozen. Use this procedure only for the newly requested comparison.
Keep case source, labels and timings out of the public Git repository.

1. A person independent of rule and worker changes selects eligible
   previously unseen cases. Record source eligibility, repository
   revisions, license, selection method, exclusions and timestamps.
   Use stable opaque case IDs. Avoid names or metadata containing
   ground-truth labels. Set aside the existing OWASP and Juliet cohorts.
2. Before exposing labels, assign independent reviewers, freeze the case
   inventory and the reviewed engine, scanner versions, policies and
   configuration digests for the three arms. One fixture input file
   per case can also be a case archive. The inventory stores content
   hashes and IDs without local filenames.
3. Run the scanner union, the same union with the narrow improved
   weak-digest rule, and the configured full workflow, on identical
   inputs. Pin the same original scanner coverage across arms. Keep
   execution disabled until the owner has approved the new scanner
   run. Record incomplete observations and any scope exclusions.
4. Counterbalance the review order and conceal arm names from reviewers
   where practical. Record elapsed human review time separately from
   machine latency. Hash the three arm outputs and publish their hashes
   to the study reviewer before unblinding. An independent label keeper
   releases the oracle only after the output seal has been recorded.
5. Score in an offline separate process. Ground-truth IDs are never
   passed to scanners or to the workflow. Preserve the timestamped
   freeze, label author identity, assignments and tool receipts privately.
   A SHA-256 alone cannot prove who labeled a case or when it was seen.

## CLI and input formats

~~~bash
python -m benchmark.rc_blind_evaluation freeze \
  --root PRIVATE_CASE_ROOT --selection PRIVATE_CASE_SELECTION.json --output cohort.json
python -m benchmark.rc_blind_evaluation score \
  --cohort cohort.json --cohort-sha256 APPROVED_COHORT_SHA \
  --oracle PRIVATE_ORACLE.json --oracle-sha256 APPROVED_ORACLE_SHA \
  --arm-lock PRIVATE_ARM_HASHES.json --scanner-union union.json \
  --improved-rule improved.json --full-workflow workflow.json
~~~

- Case selection is a JSON object from opaque case ID to relative file
  path. The output cohort has a schema and a cases map from ID to digest.
- Oracle schema is penguin.blind-oracle.v1. Fields are cohort_sha256
  and cases. Each case supplies observations, a map from independent
  location ID to finding ID or null for confirmed negatives, and claims,
  a map from opaque claim ID to supported, unsupported or unassessed.
- Arm schema is penguin.blind-arm.v1. Fields are arm, cohort_sha256,
  configuration_sha256 and cases. A case records state (complete or
  incomplete), groups (arrays of opaque observation IDs), claims
  (IDs of asserted claims), and timings_ms (reviewer pseudonym to
  elapsed integer milliseconds; use an empty object if unmeasured).
  Predictions and labels must use a common location/claim ID inventory.
- PRIVATE_ARM_HASHES maps scanner_union, improved_rule and full_workflow
  to their pre-unblinding byte hashes. The scorer rejects missing cohort
  cases, scope mismatches, changes to sealed bytes and overlapping groups.

Misses count unique positive findings. False merges count pairs of
independently labeled positive observations from different findings
that the arm grouped together. False alert locations and unlabelled
locations are separate. Unsupported claims and unassessed claims are
reported separately. Report reviewer medians only on matched
reviewer/case observations across all arms and show that sample size.
Absent times remain null. Treat incomplete case counts as scope limits.

The improved-rule fixture uses synthetic Java syntax only. Run
`semgrep --test demo/evaluation/rules` with the reviewed Semgrep version.
This tests the rule behavior. The scorer tests validate the arithmetic
and fail-closed conditions. Both are authored fixtures. The independent
cohort, immutable arm outputs, oracle and human timings remain a separate
evidence gate.
