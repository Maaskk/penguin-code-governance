# Implementation checkpoint

Branch ossama/r0-evidence-runtime starts at f751e8b (open PR #6). Main b672a4a includes the approved team merge. Live server and store match main; the UI matches f724985. Rechecked using git ls-remote, gh pr view 6 and in-container SHA-256. No merge or deployment performed.

The restored R0 audit, raw scanner and reference experiment results are in docs/audit and docs/research. Baseline on 24 selected hash cases is TP 6, TN 12, FP 0, FN 6. The new experimental A1 runner used both real scanner images with zero model requests; its saved deterministic checkpoint resumed without rerunning tools. Historical four-role local advice, software fixture tests, and hosted model execution are separate evidence classes.

At resume the inherited partial severity patch passed 17 Python tests before the latest ASVS test was added. Browser tested evidence lookup, incomplete coverage, review persistence and Markdown export. Still pending at this checkpoint: invocation overrides, separate raw and effective levels, full-tree configuration experiments, and hosted model evidence.
