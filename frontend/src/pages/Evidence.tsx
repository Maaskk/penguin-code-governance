import { useState, type FormEvent } from "react";
import { readEvidence, groupEvidence, type Group } from "../lib/evidence";
import "./evidence.css";

interface Review {
  groups: Group[];
  tools: string[];
  count: number;
  unlocated: number;
  partial: boolean;
  created: string;
  files: { name: string; sha256: string }[];
}
export function Evidence() {
  const [review, setReview] = useState<Review>();
  const [notes, setNotes] = useState<Record<number, string>>({});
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
          return {
            file: { name: file.name, sha256 },
            ...readEvidence(new TextDecoder().decode(bytes)),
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
      setNotes({});
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not read the reports.");
    } finally {
      setBusy(false);
    }
  }
  function save() {
    if (!review) return;
    const report = {
      ...review,
      method:
        "First location per result, matching local file:/// paths to absolute paths. Imported reports with reviewer notes.",
      groups: review.groups.map((g, i) => ({
        ...g,
        reviewerNote: notes[i] ?? "",
      })),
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
      <a href="/">← Penguin AppSec</a>
      <header>
        <span>LOCAL REVIEW &nbsp; / &nbsp; SARIF 2.1.0</span>
        <h1>Compare scanner reports</h1>
        <p>
          Choose reports from the same revision and source root. Penguin groups
          the first location of each result by file and line, matching file:///
          paths to local absolute paths. A shared line can contain different
          issues.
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
              <article key={i}>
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
                <label>
                  Decision, supporting evidence and ASVS reference if applicable
                  <textarea
                    name={"note-" + i}
                    maxLength={2000}
                    value={notes[i] ?? ""}
                    onChange={(e) =>
                      setNotes({ ...notes, [i]: e.target.value })
                    }
                  />
                </label>
              </article>
            ))}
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
