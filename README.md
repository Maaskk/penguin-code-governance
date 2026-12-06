# penguin-code-governance
Pull request review for static analysis findings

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
