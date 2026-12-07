# Juliet CWE-328: post-baseline development follow-up

Inputs: official 51-file source cohort and user-provided scanner receipts; frozen oracle SHA-256 a859baf666417711d9b6302d22cf03a177374262467d995782031e0868f2f759. Semgrep and PMD raw artifact SHA-256 f8363f643b02b33ea5604bef832a700a63a72529600d40fe8f91b700ba296b88 and 58cf8b6fdee0442173ee39d529012adfea0820f07899c0c665fce6a313ba7e0a. Evaluator validates the declared policy/image contract, receipts and source/annotation hashes, not cryptographic attestation. The detector takes only the source manifest and files, not oracle labels or SARIF. It parses Java without target compilation or execution; only the trusted helper is compiled. Direct qualified or explicitly imported MessageDigest calls with literal algorithm arguments are classified using a weak list (MD2, MD5, SHA, SHA1). Obvious same-file shadowing and dynamic args abstain. No full type attribution, static-import coverage, alias resolution, interprocedural flow, reachability, purpose or exploitability proof. Nonweak-list selections are not secure verdicts. Bounded source size/count and process timeout, trusted local input workspace.

| Arm | TP | FP | FN | TN (annotated only) | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Semgrep custom | 34 | 0 | 17 | 96 | 1 | 0.6667 | 0.8 |
| PMD custom | 34 | 0 | 17 | 96 | 1 | 0.6667 | 0.8 |
| Scanner union | 34 | 0 | 17 | 96 | 1 | 0.6667 | 0.8 |
| AST literal discovery | 51 | 0 | 0 | 96 | 1 | 1 | 1 |
| Hybrid | 51 | 0 | 0 | 96 | 1 | 1 | 1 |

Same cohort after baseline miss inspection; this is a simple deterministic coverage fix, not evidence of agentic benefit or independent generalization. The two existing custom rules exclude MD2. A trivial rule expansion is an important future ablation baseline. Labels describe Juliet intended sites; shared helper not independently verified, no execution. No claim of complete security coverage. Reproduce with benchmark/evaluate_digest.py and the externally supplied frozen oracle and probe directory; neither is embedded as executable data. Actual 8 focused tests and real evaluation passed in assistant environment, full repository suite pending.
