# Penguin | Agent d’audit SAST orchestré multi-outils

Start at the deployed homepage. **Compare SARIF files** accepts new SARIF 2.1.0 reports locally without an account. Select up to four files from the same revision and source root, review differences, and export JSON with input hashes and reviewer notes. Files and notes stay in the browser. This comparison does not execute scanners.

Sign in for **New audit** on approved revision pairs. Personal accounts can check a new npm lockfile from **Repositories** with consent. **Public tool runs** requires operator access, a configured GitHub credential and fixed inputs. Check coverage for each tool before presenting results.

[Project 24 presentation guide in French](docs/release/PRESENTATION-24.md) · [Frontend development](frontend/README.md)

## Original pull request dashboard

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

## Legacy local Compose service

From the repository root run `docker compose -f deploy/compose.yml --profile model up -d --build`, then `docker compose -f deploy/compose.yml exec model ollama pull qwen2.5:0.5b`. The report service binds to localhost:18793. Access the VPS through an authenticated SSH tunnel. Use the same tunnel for the API docs at /docs. POST review decisions only within the authorized team. The deployment uses a single team identity boundary.

Import a report by piping a JSON object containing a report and numeric sequence into `docker compose -f deploy/compose.yml exec -T reports python store.py`. List saved scans at /api/runs. Open /?run=ID for a previous scan. Export its reviewed Markdown at /report.md?run=ID or scanner evidence at /report.sarif?run=ID. The publish workflow imports GitHub run artifacts using a separate command-restricted SSH key and pinned host key. The service reconstructs its pages from validated JSON.

[OWASP Java Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava) · [ASVS cryptography requirements](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x20-V11-Cryptography.md)

## Review dashboard

Open `demo/index.html` directly in a browser for the standalone dashboard, using
the unchanged fictional `demo/report.json` from PR #5 (`0b56cb8`). No server or
scanner installation is needed. Production reports are embedded by
`app/review.py` into the same `app/review.html` template.

Filter findings by original scanner severity and review state (`New` or
`Existing`). Both filters match the same evidence record. Selecting a finding
shows all its scanner evidence, even when only one scanner matches a filter.
The panel preserves each scanner's file, line, rule, severity, message, state,
and fingerprints when supplied. Differing severities are flagged for review.

The workspace also includes report overview cards, case-insensitive search
across files, rules, messages and scanners, a scanner filter, disagreement-only
mode, severity/file sorting, and export of the unchanged input report as JSON.
Overview counts describe the whole report; the inbox count reflects filters.
The responsive layout stacks the inbox and evidence on smaller screens.

Generated reports use the pipeline's `reviews` rule-family groups. The older
PR #5 sample has no `reviews`, so its findings are grouped by source location
as in the original preview. Scanner completion status remains visible even
when no findings are available.

Use Tab to reach filters and findings, arrow keys in the native selects, and
Enter or Space to select a finding. Focus outlines, selected-button state,
and an announced result count support keyboard and assistive technology use.

Run dashboard DOM regression checks with Node.js 18+ and pnpm:

```sh
pnpm install --frozen-lockfile
pnpm test
python -m unittest discover -s tests -p 'test_*.py'
```

The DOM checks cover search, sorting, scanner filtering, overview counts,
single-scanner and disagreement evidence,
selection retention, empty/error states, accessible control semantics, and
untrusted scanner text. Native Enter and Space activation, search, and the
narrow-screen layout were also checked in the browser.

## Follow a change through Penguin

1. A pull request starts the GitHub Actions scanner job in `.github/workflows/scan.yml`. Semgrep and Bandit inspect source. Trivy compares dependency advisories and configuration checks on both commits. A separate CycloneDX SBOM lists the head commit’s detected packages. Download it from the private run artifact. Missing scanner output is marked incomplete.
2. `app/review.py` reads SARIF, preserves original rule messages and distinguishes newly reported issues from existing ones. `app/agents.py` groups evidence and determines the initial priority. A missing baseline preserves the head findings with an unknown comparison state.
3. The trusted publisher imports JSON into SQLite through `deploy/store.py`. The restricted import command on the VPS rebuilds the results from evidence. Open **Scan history** in the live dashboard to revisit earlier revisions.
4. Open a finding in Hamza’s `app/review.html`, then select **Ask the local review agent**. The `assist` endpoint in `deploy/server.py` runs four roles sequentially through one Ollama model. The launcher role checks scanner coverage or rules. The deduplicator inspects rule or location evidence. The evaluator reads levels or the previous decision. The ASVS writer consults a mapping or the decision. Expand **Agent activity** to see which tools were actually chosen and what they returned. A human records the final decision and can export the reviewed Markdown.
5. Other static scanners that emit compatible SARIF can be imported without a new frontend. Name the files `base-TOOL.sarif` and `head-TOOL.sarif`, then include TOOL in the renderer’s `--tools` list. Normalize tool-specific path conventions first. The current ASVS mapping covers the hash rule family. Additional scanner rules require curated mappings and tests.

The default deployment serves one trusted team over SSH. The app has no per-user accounts or tenant isolation. For a company pilot, start with one repository, document accepted tools and retention, test restoring SQLite, and verify who can access reports before connecting private source. An SBOM is an inventory of detected dependencies, not proof every dependency is known.

### Named team access

On the private SSH or HTTPS deployment, provision each login interactively with `docker compose -f deploy/compose.yml exec reports python accounts.py NAME viewer` or use the `reviewer` role. Re-running the command rotates the password. Start the service with `PENGUIN_AUTH=accounts docker compose -f deploy/compose.yml up -d reports` and retain that setting in the deployment environment. The browser prompts for credentials. Viewers can inspect and export reports. Reviewers can request model advice and record decisions under their name. The existing tunnel mode records decisions as “SSH team.” Keep Basic authentication inside an encrypted connection. Individual authentication does not isolate multiple customer organizations.
