# Project 24 · forensic baseline, 6 December 2026

Scope: the private team repository, its recorded GitHub runs and its authorized review service. Line numbers below refer to the pre-change feature commit f751e8b. Catalogue page 5 requires arbitration by four named agents, tool orchestration, memory, feedback, Semgrep/CodeQL and evaluation on OWASP Benchmark and Juliet. Penguin is the team name.

| Component | Status | Evidence and boundary |
|---|---|---|
| Team work | VERIFIED | Remote main b672a4a contains Hamza's approved PR #5. hamza/dashboard da66b6a. PR #6 is open at f751e8b. The new local branch starts there so both contributions can be exercised together. |
| CI execution | VERIFIED for one revision | Downloaded GitHub Actions artifact from run 47684240642. Report identifies f751e8b, four scanner statuses complete, six raw findings. Workflow scan.yml:15–71 uses trusted base policy, head/base checkouts and SARIF. Reported tool completion alone does not establish file or rule coverage. |
| SAST | PARTIAL | app/scan.sh:5–21 runs Semgrep and Bandit in resource-limited, network-disabled containers. app/rules.yml has five rules. Java PMD runs in benchmark/run.sh:22–25 only. CodeQL eligibility and a Juliet baseline are outstanding. |
| Supply chain | PARTIAL | Feature workflow includes pinned Trivy image, vulnerability/IaC reports and CycloneDX. Scanners depend on available DB/rules. No production exposure claim follows from the SBOM. |
| Normalization | PARTIAL | app/review.py:8–60 rejects failed invocations and preserves head results with missing baseline. Configuration errors, malformed nested objects, partial observations, and evidence provenance require stronger treatment. The original upload retains derived reports only. |
| Data and review | PARTIAL | deploy/store.py:14–66 hashes report bodies, appends events and rehydrates current decisions. deploy/server.py:91–105 records reviewer identity and history. Monotone sequence is local to the database. Tenant isolation, expiring approvals, optimistic concurrency and a transactional delivery outbox are missing. |
| Frontend | PARTIAL | app/review.html:38–92 and :153 onward render filterable findings, original normalized observations, decisions and trace. Seven jsdom cases passed; the navigation shim warns on reload. No full-browser recovery or keyboard-to-remediation proof. demo/ holds example data. |
| CI governance | PARTIAL | comment.yml verifies PR head then updates a marker comment. A change between verification and write is possible. A green job can emit an incomplete-report artifact. No verified enforced merge-group or release gate. |
| Host | VERIFIED snapshot | x86_64 AMD EPYC, 4 CPUs, 7.8 GiB RAM, 2.8 GiB available, no swap, 28 GiB free on root. Service port bound to loopback 18793; container root filesystem read-only and nonprivileged. Report process about 33 MiB idle, model container about 77 MiB idle. GPU not established. |
| Deployment drift | VERIFIED | In-container server.py and store.py SHA-256 begin 0c4e12ac and f76631ef (match main). Live review.html a871e9d7 matches historical f724985 and differs from main d9371bf7 and feature b1de4e3b. Most recent report contains four scanner statuses despite older server/UI. Artifact, interface and service release must be identified separately. |
| Auth and recovery | PARTIAL / UNVERIFIABLE | Feature deploy/accounts.py:13–49 supports named roles. Default deployment uses tunnel authentication. No restore, production TLS termination, cross-tenant behavior or failover verified. |
| Test baseline | VERIFIED | On macOS with Python 3.14.5 and Node 24.12.0, python3 -m unittest discover -s tests -v (5 passed, 1.46s including wrapper) and node --test tests/dashboard.test.cjs (7 passed, 4.91s). Both exited 0. Tests include baseline-loss regressions and use fixtures; they do not establish hosted model quality. |

## The four roles before this branch

app/agents.py:12–45 deterministically groups by location and rule family, chooses the highest recognized severity, emits four stage summaries and maps the hash family to a single ASVS topic. These summaries also exist with inference disabled. deploy/server.py:107–158 is the separate, manual POST assistant. Each stage asks the model to choose one of two names via a JSON enum. The selected value is an existing observation in memory. The next prompt includes it. A fifth call chooses a question from a fixed list.

| Role | Available operations | Live saved choice | Effect |
|---|---|---|---|
| Lanceur-Analyseurs | check_scanners, read_rules | check_scanners | Reads completion map. No scanner dispatch. |
| Déduplicateur | compare_locations, read_rules | read_rules | Reads evidence. Groups already exist. |
| Évaluateur-Sévérité | compare_levels, recall_review | compare_levels | Reads priorities/decision. No source retrieval or changed severity. |
| Rédacteur-ASVS | lookup_asvs, recall_review | recall_review | Reads topic/previous human decision. Cannot verify a requirement. |

Read-only retrieval of stored run 21dd238009c7d7fedb48567d confirmed these selections and model qwen2.5:0.5b. Ollama listed digest a8b0c5157701 and no loaded model at inspection. This is a historical trace. A fresh local-model request would write an event and conflict with the read-only baseline and hosted-only target. Historical token usage and latency are unavailable. The old loop terminates after five calls; it has no action-dependent termination, durable mid-run checkpoint or independent verifier. Advice cache checks policy integer, model name and human decision. It cannot establish model revision or prompt freshness.

## Baseline and six false negatives

A fresh temporary checkout on the existing host ran bash benchmark/run.sh with disposable scanner containers, networking disabled inside them. No target application was built or executed. See [raw files and execution log](../research/r0/). Run time 50.05s, exit 0. The fresh evaluation.json is byte-identical to benchmark/results/evaluation.json. Upstream BenchmarkJava revision cf1a3e951c25e07dee587d5d6f5474f22f81928c, Semgrep 1.188.0, PMD 7.10.0. Selection is the first 12 positive and 12 negative hash cases by ID; labels used in selection, no independent holdout. Each tool, their union and the grouped result yield TP 6, FP 0, FN 6, TN 12. Precision 100%, recall 50%, F1 66.7%, accuracy 75%, specificity 100%. Sixteen digest alerts reduce to eight location groups across six positive files. Other rules are excluded by the evaluator.

| BenchmarkTest | Property read | Digest call |
|---|---:|---:|
| 00003 | 71 | 72 |
| 00029 | 55 | 56 |
| 00074 | 77 | 78 |
| 00143 | 76 | 77 |
| 00226 | 73 | 74 |
| 00227 | 88 | 89 |

Each row was checked against its own Java blob in the pinned upstream tree and both result sets. The property key is hashAlg1 and the fallback literal is SHA512. The real configuration sets hashAlg1=MD5 at src/main/resources/benchmark.properties:4. The next line in every case passes a variable to MessageDigest.getInstance. Neither the literal operand rule in app/rules.yml:23–30 nor the literal XPath in benchmark/pmd.xml:8 resolves this reference. benchmark/evaluate.py:23–25 copies only selected Java sources, excluding the resource. These are scanner/scope misses before grouping. Future work must test general resource resolution against unseen independent cases including strong algorithms and missing resources.

## Reference experiments

Reviewed both handoff archives and reran experiment.py, extended.py and lab.py in a disposable directory. All three regenerated JSON files matched the supplied SHA-256 checks byte-for-byte. The stored outputs in docs/research/r0 are synthetic experiments. Conservative clustering still missed two duplicate pairs, saved-version checks passed five constructed race cases, and context-bound signatures passed fifteen constructed signature cases. None establishes production concurrency, real detection, or hosted inference.

## Risk register

1. A successful workflow may contain incomplete analysis. Preserve execution receipts, display unknown coverage and fail closed wherever decisions depend on completeness.
2. Repository-controlled strings, prior decisions and model output cross trust boundaries. Keep hosted work opt-in and bounded to approved public data, with validation outside the model.
3. Multiple teams sharing a database would cross the current authorization boundary. Limit deployment to a single team until scoped authorization, versioned decisions and revocation are exercised end to end.
4. Existing release files disagree and restore evidence is absent. Require an immutable release manifest and a successful restore rehearsal before a rollout.
5. One deliberately balanced category and a historical trace do not measure agent effectiveness. Freeze disjoint evaluation sets and compare identical attempted cases across methods.
