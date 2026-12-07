# Configuration-aware Java analysis · 7 December 2026

Two isolated static scanners saw the entire tracked public Git tree identified in scope. No application code was executed. The unchanged original 24-case experiment was rerun separately (34.85 s, exit 0, byte-identical evaluation.json). Keeping both engines and rules fixed, adding the resources to the scanned tree did not change their predictions on those 24 files. Their individual digest rules match literals in Java. The six remaining positives use an algorithm variable initialized from Java Properties. This isolates a semantic coverage limitation after removing the missing-file limitation of the older harness.

ConfigDigest.java parses blocks with the JDK compiler tree API under -proc:none. It follows locally constructed Properties objects, literal classpath resource loads, named getProperty lookups and flow into MessageDigest.getInstance. It resolves class-relative or loader-root resource paths within the supplied resource root, reads Properties with Java semantics and stops at an unsupported intervening statement. It never builds the target. TSV columns identify source path, sink line, resource-load line, property-read line, resource path, resource SHA-256, key and policy classification. The digest policy flags a bounded set of historical weak algorithms. A flag establishes a candidate and leaves cryptographic purpose for review.

| Population and method | TP | TN | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Original 24, unchanged engines on full tree | 6 | 12 | 0 | 6 | 100% | 50% | 66.7% |
| Original 24, union plus resource resolution | 12 | 12 | 0 | 0 | 100% | 100% | 100% |
| All 236 hash-category files, unchanged engines | 89 | 107 | 0 | 40 | 100% | 69.0% | 81.7% |
| All 236 hash-category files, union plus resource resolution | 129 | 107 | 0 | 0 | 100% | 100% | 100% |
| Eight separately authored files, resolver only, strict | 3 | 4 | 0 | 1 | 100% | 75% | 85.7% |

The complete tree had 5,727 files. Semgrep records 2,766 scanned targets and explicit skips. The source parser read 2,767 Java files with zero parse diagnostics. Neither metric measures runtime coverage. Unresolved cases count as no positive prediction in strict scoring. The eight authored cases form four weak/corrected pairs using different classes, packages, keys, names and algorithms. An intervening method call breaks both members of the shipping pair. Six of eight resolved. Known development cases, repetitive public benchmark templates and author-created tests do not constitute an independently blinded holdout.

Reproduce with bash benchmark/full_snapshot.sh CHECKOUT NEW_DIRECTORY on a Linux worker with Docker, GNU timeout, the two pinned images, Python and a JDK with source-file launcher and compiler tree APIs (tested locally with JDK 26). The recorded scans ran on the existing VPS and the AST/scoring steps ran on macOS with the same revision. For scoring alone, run python3 benchmark/configuration_eval.py EXTRACTED_SNAPSHOT docs/research/config-snapshot. Neither analysis nor the hosted protocol reads evaluation labels. Remaining limits include aliases, intervening calls, external overlays, multiple classpath roots, arbitrary class loaders, reflection, other digest APIs and unknown algorithms. No held-out Juliet, production, organization-wide or AI detection score is implied.
