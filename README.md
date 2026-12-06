# Penguin | Agent d’audit SAST orchestré multi-outils

Static analysis review for pull requests. Open the [interactive example via a local checkout](demo/index.html) in a browser. It contains fictional findings illustrating two tools reporting the same line.

![Penguin review screen](demo/preview.png)

## Pull request review

GitHub Actions scans the base and head trees with Semgrep and Bandit using the base commit's rules. The included rules flag console output, Python assertions and MD5 usage for review. Bandit also runs its built-in Python checks. They are starter policy checks. The read-only scan job produces report.json and a standalone HTML report. A separate trusted workflow updates a single PR comment. Download the run artifact and open index.html. Missing scanner output results in a partial report. Reports expire after 14 days.

## Reviewing scanner evidence

Run the renderer with Python 3 and SARIF files named base-semgrep.sarif, head-semgrep.sarif and, for a licensed second scanner, base-codeql.sarif and head-codeql.sarif.

    python3 app/review.py --input scans --output report --repo team/project --commit HEAD --title 'PR review' --tools semgrep codeql

The interface groups reports by exact file and line for inspection. New findings are compared per rule and path using scanner fingerprints when available, falling back to line number. Line movement without fingerprints can appear as a new alert. Groups are suggestions for human review. A clean starter scan cannot establish ASVS compliance.

## Team

Ossama Ashad owns scanner integration and CI. Hamza Elhaddaji owns the findings list and detail panel. Work from feature branches and open a pull request for teammate review.

## VPS report viewer

The FastAPI container serves the published HTML at / and its source data at /api/report. Copy a verified run artifact into deploy/reports and run docker compose -f deploy/compose.yml up -d --build. The port binds to loopback for access through an authenticated SSH tunnel. Publish both files from the same run.
