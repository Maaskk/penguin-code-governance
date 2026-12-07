# Implementation checkpoint

Branch ossama/r0-evidence-runtime starts at f751e8b (open PR #6). Main b672a4a includes the approved team merge. Live server and store match main; the UI matches f724985. Rechecked using git ls-remote, gh pr view 6 and in-container SHA-256. No merge or deployment performed.

The restored R0 audit, raw scanner and reference experiment results are in docs/audit and docs/research. Baseline on 24 selected hash cases is TP 6, TN 12, FP 0, FN 6. The new experimental A1 runner used both real scanner images with zero model requests; its saved deterministic checkpoint resumed without rerunning tools. Historical four-role local advice, software fixture tests, and hosted model execution are separate evidence classes.

At resume the inherited partial severity patch passed 17 Python tests before the latest ASVS test was added. Browser tested evidence lookup, incomplete coverage, review persistence and Markdown export. Still pending at this checkpoint: invocation overrides, separate raw and effective levels, full-tree configuration experiments, and hosted model evidence.

## SARIF severity slice · 7 December

Restored baseline commit 2404271. app/sarif_levels.py resolves explicit result levels, non-failure kinds, the selected invocation's overrides, rule defaults and the SARIF warning fallback. Extension descriptors and the implicit single-invocation index are supported. app/review.py stores the raw optional value, effective scanner level and its origin. Reviewer adjudication is separate from suggested priority in the API and UI. Legacy reports retain their prior interpretation and identity. Source: OASIS SARIF 2.1.0 §§3.27.10, 3.48.6 and 3.51.3. Reviewed the Trail of Bits sarif-parsing skill against the standard.

python3 -m unittest discover -s tests -v passed 21 cases. The 16 original digest alerts contain no explicit result levels; their eight pairs each resolve to Semgrep error and PMD warning. tests/browser_severity.cjs used actual FastAPI, SQLite and Chrome on a disposable local database. It saved a human note and verified both original effective levels and the suggested error priority survived reload. See docs/research/severity/browser.json. Main, the open PR and live container hashes still match the prior forensic inventory.

## Java resource evidence slice · 7 December

Severity/browser checkpoint b39e3b4. Reran the original 24-case benchmark (34.85s, identical evaluation). Repeated the two scanners against all tracked files and ran java -Xmx600m app/java/ConfigDigest.java SNAPSHOT src/main/resources on the same revision. Ran python3 benchmark/configuration_eval.py and python3 benchmark/configuration_pairs.py. All exited 0. Raw SARIF, metrics, per-site provenance, timing and limitations are in docs/research/config-snapshot. The union recovered the six development misses. Across the full repeated hash category it scored 129 TP, 107 TN, 0 FP, 0 FN. On eight authored cases, strict resolver recall was 75%, with a deliberate unsupported intervening-call case. These are deterministic results. No hosted calls, paid services, new packages or production writes.

## Source-grounded investigation runtime · 7 December

Shared checkpoint 1a70d93: Ossama reported all 25 tests passed on macOS. Added app/investigation.py and tests/test_investigation.py on ossama/r1-source-evidence. The new runtime bounds lookup targets and steps, revalidates citations from immutable Git objects, labels deterministic and scripted fixture modes separately and never confirms or dismisses vulnerabilities. Eight new tests plus four source-evidence tests passed in a temporary local fixture environment (12 tests, 0.384 s); complete repository integration suite not rerun after this slice. No hosted calls or VPS changes. See docs/architecture/investigation-contract.md. Hamza owns application APIs and UI on his separate branch.
