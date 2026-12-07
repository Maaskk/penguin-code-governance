# SQL injection baseline v1: observed results

100 balanced public OWASP files, two custom Semgrep rules, one scan, exit 0. Source and scanner output not independently inspected by the assistant yet; numbers recorded from the Mac output.

| Arm | TP | FP | FN | TN | Precision | Recall | F1 | Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Sink control | 37 | 38 | 13 | 12 | 49.33% | 74% | 59.20% | 49% |
| Request taint | 31 | 24 | 19 | 26 | 56.36% | 62% | 59.05% | 57% |

Policy SHA-256 80298f06e10d7e34c1c7a98f126059f5ccbd27096c8b63342c9a31f39601a129. Raw scanner SHA-256 664616cadb7ab9d4ce6248389e7b90d21686afa97e8630df27e10fa4f8c5fe7d. No model calls. Taint improves precision and specificity, reduces recall; accuracy rises but F1 slightly falls. Need exact paired outcomes before attributing causes or estimating benefit of union. The new audit rechecks the recorded baseline against the selected labels and source hashes at the pinned commit, raw artifact and rule hashes, exit code, score and reported line bounds. Its ZIP includes public benchmark sources and labels for research only; do not feed labels into the future detector. Local trusted input and storage, no authenticated scan attestation. Four synthetic audit tests passed; actual saved artifact audit pending. No inference of exploitability or performance of full Semgrep product. Future evaluation must exclude these 100 development cases.

## Paired audit: Mac verification

Four focused tests passed in 0.004s. The actual saved baseline audit succeeded, reproduced both original scores, and reported the same frozen artifact and policy SHA-256 values. No fresh scans.

| Label | Both rules | Sink only | Taint only | Neither |
|---|---:|---:|---:|---:|
| Positive | 31 | 6 | 0 | 13 |
| Negative | 24 | 14 | 0 | 12 |

Taint predictions are a strict subset of sink predictions on this cohort. Union equals sink control, intersection equals taint. The taint rule removes 14 false positives but also loses six true positives. Investigation priorities: shared 13 false negatives, six additional taint false negatives, 24 shared false positives, and counterexamples from correctly classified files. These are file-level outcomes and not yet verified semantic failure causes. The public evidence ZIP was generated on the Mac but has not been uploaded to the assistant; source-level forensic analysis is pending. Preserve these policies and raw artifacts. No detector changes until source evidence is reviewed.
