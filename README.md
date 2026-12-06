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

## Demonstrating the audit

PR scans run Semgrep and Bandit. The Java benchmark runs Semgrep and PMD against a pinned OWASP BenchmarkJava commit. From the repository root, run `bash benchmark/run.sh /tmp/penguin-benchmark-results` with Docker, Git and Python 3.10+. Benchmark programs are read as source. The evaluation selects the first twelve positive and twelve negative CWE-328 cases. Each scanner found six positives and flagged zero negatives on this sample. Six positives were missed. Grouping reduced sixteen alerts to eight review locations. Scores are per test file. The measured rules cover a narrow set of digest patterns.

The four stages record scanner coverage, group compatible evidence by location and rule family, arbitrate severity and associate reviewed hash use with ASVS v5.0.0-11.4.1. A reviewer checks the actual cryptographic purpose. Open a finding and select **Ask the local review agent** to run the four-role model workflow. Each role selects from bounded read tools. The API stores the tool trace, advice and reviewer decisions in SQLite. The model runs only when requested. Markdown exports include human decisions. SARIF retains the original scanner evidence.

## Running the team service

From the repository root run `docker compose -f deploy/compose.yml --profile model up -d --build`, then `docker compose -f deploy/compose.yml exec model ollama pull qwen2.5:0.5b`. The report service binds to localhost:18793. Access the VPS through an authenticated SSH tunnel. Use the same tunnel for the API docs at /docs. POST review decisions only within the authorized team. The deployment uses a single team identity boundary.

Import a report by piping a JSON object containing a report and numeric sequence into `docker compose -f deploy/compose.yml exec -T reports python store.py`. List saved scans at /api/runs. Open /?run=ID for a previous scan. Export its reviewed Markdown at /report.md?run=ID or scanner evidence at /report.sarif?run=ID. The publish workflow imports GitHub run artifacts using a separate command-restricted SSH key and pinned host key. The service reconstructs its pages from validated JSON.

[OWASP Java Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava) · [ASVS cryptography requirements](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x20-V11-Cryptography.md)
