import { useState, type FormEvent } from "react";
import { readEvidence, groupEvidence, type Group } from "../lib/evidence";
import { pendingDecision, reviewRecord, type Decision } from "../lib/evidence";
import { ReviewDecision } from "./ReviewDecision";
import "./evidence.css";

interface Review {
  groups: Group[];
  tools: string[];
  count: number;
  unlocated: number;
  partial: boolean;
  created: string;
  files: {
    name: string;
    sha256: string;
    tools: string[];
    partial: boolean;
    located: number;
    skipped: number;
  }[];
}
export function Evidence() {
  const [review, setReview] = useState<Review>();
  const [decisions, setDecisions] = useState<Record<number, Decision>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [limit, setLimit] = useState(10);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const files = Array.from(
      (e.currentTarget.elements.namedItem("reports") as HTMLInputElement)
        .files ?? [],
    );
    setError("");
    setBusy(true);
    try {
      if (
        !files.length ||
        files.length > 4 ||
        files.reduce((sum, f) => sum + f.size, 0) > 8 * 1024 * 1024
      )
        throw Error("Select 1–4 reports totalling up to 8 MiB.");
      const results = await Promise.all(
        files.map(async (file) => {
          const bytes = await file.arrayBuffer();
          const hash = await crypto.subtle.digest("SHA-256", bytes);
          const sha256 = Array.from(new Uint8Array(hash), (b) =>
            b.toString(16).padStart(2, "0"),
          ).join("");
          const parsed = readEvidence(new TextDecoder().decode(bytes));
          const receipt = {
            tools: parsed.tools,
            partial: parsed.partial,
            located: parsed.items.length,
            skipped: parsed.unlocated,
          };
          return {
            file: { name: file.name, sha256, ...receipt },
            ...parsed,
            items: parsed.items.map((row) => ({
              ...row,
              reportSha256: sha256,
            })),
          };
        }),
      );
      if (new Set(results.map((r) => r.file.sha256)).size !== files.length)
        throw Error("Remove duplicate reports and try again.");
      const items = results.flatMap((r) => r.items);
      setReview({
        groups: groupEvidence(items),
        tools: [...new Set(results.flatMap((r) => r.tools))],
        count: items.length,
        unlocated: results.reduce((n, r) => n + r.unlocated, 0),
        partial: results.some((r) => r.partial),
        created: new Date().toISOString(),
        files: results.map((r) => r.file),
      });
      setLimit(10);
      setDecisions({});
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not read the reports.");
    } finally {
      setBusy(false);
    }
  }
  const openCount =
    review?.groups.filter(
      (_, i) =>
        !decisions[i] ||
        decisions[i].outcome === "pending" ||
        decisions[i].outcome === "deferred",
    ).length ?? 0;
  function save() {
    if (!review) return;
    const groups = review.groups.map((group, i) => {
      const record = reviewRecord(
        group,
        decisions[i] ?? pendingDecision,
        review.partial || review.unlocated > 0,
      );
      return { ...group, ...record, reviewerNote: record.reviewer.reason };
    });
    const invalid = groups.findIndex((g) => g.missing.length);
    if (invalid !== -1) {
      document
        .getElementById(`location-${invalid + 1}`)
        ?.scrollIntoView({ block: "start" });
      setError(
        "Location " +
          (invalid + 1) +
          " needs attention. " +
          groups[invalid].missing.join(" "),
      );
      return;
    }
    setError("");
    const report = {
      schema: "penguin.local-review.v2",
      exportedAt: new Date().toISOString(),
      coverageStatus:
        review.partial || review.unlocated ? "incomplete" : "scope_unverified",
      reviewCounts: {
        pending: groups.filter((g) => g.reviewer.outcome === "pending").length,
        deferred: groups.filter((g) => g.reviewer.outcome === "deferred")
          .length,
      },
      ...review,
      stages: [
        {
          role: "launcher",
          mode: "imported_reports",
          reports: review.files.length,
          newScans: 0,
          tools: review.tools,
        },
        {
          role: "deduplicator",
          observations: review.count,
          locations: groups.length,
          method: "candidate_locations",
        },
        {
          role: "severity",
          policy: "highest_recorded_level",
          disagreements: groups.filter((g) => g.disagreement).length,
        },
        {
          role: "asvs",
          archivedCandidates: groups.filter((g) => g.archivedAssessment).length,
          reviewerProposals: groups.filter(
            (g) => g.reviewer.applicability === "candidate",
          ).length,
          awaitingOrDeferred: openCount,
        },
      ],
      method:
        "First location per result, matching local file:/// paths to absolute paths. Imported reports with reviewer notes.",
      groups,
    };
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }),
    );
    a.download = "penguin-review.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  }
  return (
    <main className="evidence-page">
      <a href="/">← Penguin AppSec home</a>
      <header>
        <span>LOCAL REVIEW &nbsp; / &nbsp; SARIF 2.1.0</span>
        <h1>Compare scanner reports</h1>
        <p>
          Upload SARIF files from the same revision to compare ratings, document
          a decision and export your review.
        </p>
      </header>
      <form onSubmit={submit}>
        <label>
          Reports from Semgrep, CodeQL or another SARIF exporter
          <input
            name="reports"
            type="file"
            multiple
            required
            disabled={busy}
            accept=".sarif,.json,application/json"
            onChange={() => {
              setReview(undefined);
              setError("");
            }}
          />
        </label>
        <p>
          Up to 4 files · 8 MiB total. Files stay in this tab. No scanners run
          here. Export notes before changing files or leaving.
        </p>
        <button className="primary" disabled={busy || !!review}>
          {busy ? "Comparing…" : "Compare reports"}
        </button>
        {error && <p role="alert">{error}</p>}
      </form>
      <div role="status">
        {review && (
          <p>
            {review.tools.join(" · ")} — {review.count} located results ·{" "}
            {review.unlocated} skipped without a usable location
          </p>
        )}
      </div>
      {review && (
        <>
          {review.partial && (
            <p role="alert">
              At least one scanner reported an unsuccessful execution. Coverage
              is incomplete.
            </p>
          )}
          <details>
            <summary>Scanner receipts and coverage</summary>
            {review.files.map((file) => (
              <p key={file.sha256}>
                <strong>{file.tools.join(" · ")}</strong> · {file.name} ·{" "}
                {file.located} located · {file.skipped} skipped
                <br />
                {file.partial
                  ? "Execution failed or partial"
                  : "Source coverage unverified"}
                <br />
                <code>SHA-256 {file.sha256}</code>
              </p>
            ))}
          </details>
          <div className="evidence-summary">
            {[
              [review.count, "Observations"],
              [review.groups.length, "Locations"],
              [
                review.groups.filter((g) => g.disagreement).length,
                "Level differences",
              ],
            ].map(([n, label]) => (
              <div key={label}>
                <strong>{n}</strong>
                {label}
              </div>
            ))}
          </div>
          <p>
            Priority uses the highest reported level. Confirm shared locations
            before accepting or dismissing a case. Each export includes the
            report hashes and the original ratings.
          </p>
          <details className="workflow-proof">
            <summary>How the four stages handled this review</summary>
            <ol>
              <li>
                <b>Collect.</b> Imported {review.files.length} saved reports.
                Scanners ran separately. Check the receipts above for missing
                coverage.
              </li>
              <li>
                <b>Group.</b> {review.count} observations at{" "}
                {review.groups.length} locations. A person checks whether
                reports at the same line belong together.
              </li>
              <li>
                <b>Evaluate.</b>{" "}
                {review.groups.filter((g) => g.disagreement).length} locations
                with different levels. The highest reported level sets the
                proposed priority.
              </li>
              <li>
                <b>Report.</b> {openCount} locations pending or deferred. An
                ASVS proposal requires supporting evidence. Review decisions
                stay separate from the original levels.
              </li>
            </ol>
          </details>
          <button onClick={save}>Export review JSON</button>
          {!review.count && (
            <p>
              No located results. Check scanner coverage before drawing
              conclusions.
            </p>
          )}
          {review.groups
            .slice(0, limit)
            .map(({ path, line, items, disagreement }, i) => (
              <article key={i} id={`location-${i + 1}`}>
                {disagreement && <span>Review differing levels</span>}
                <h2>
                  {path} · {line}
                </h2>
                {items.slice(0, 30).map((row, j) => (
                  <p key={j}>
                    <strong>
                      {row.tool} · {row.level}
                      {row.levelSource === "default" ? " (default)" : ""}
                    </strong>{" "}
                    · <code>{row.rule}</code>
                    <br />
                    {row.message}
                  </p>
                ))}
                {items.length > 30 && (
                  <p>Showing 30 of {items.length}. Export for all results.</p>
                )}
                <ReviewDecision
                  group={review.groups[i]}
                  value={decisions[i] ?? pendingDecision}
                  incomplete={review.partial || review.unlocated > 0}
                  onChange={(decision) => {
                    setError("");
                    setDecisions((prev) => ({ ...prev, [i]: decision }));
                  }}
                />
              </article>
            ))}
          {review.groups.length > 0 && (
            <button onClick={save}>Download decisions</button>
          )}
          {limit < review.groups.length && (
            <button onClick={() => setLimit(limit + 10)}>
              Show more locations
            </button>
          )}
        </>
      )}
    </main>
  );
}
