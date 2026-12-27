import { Link } from "react-router-dom";
import { useEffect, useRef, useState } from "react";
import { post, ApiError, request } from "../lib/api";
import { consolePair, coursePairs } from "../lib/archivedPair";
import {
  readEvidence,
  groupEvidence,
  recommend,
  courseMapping,
  type Observation,
} from "../lib/evidence";
import "./arbitration.css";

const roles = [
  "Lanceur-Analyseurs",
  "Déduplicateur",
  "Évaluateur-Sévérité",
  "Rédacteur-ASVS",
];
const tasks = [
  "Choose execution or indexing order",
  "Decide whether the observations belong together",
  "Propose a triage priority",
  "Assess the available ASVS evidence",
];
const labels: Record<string, string> = {
  semgrep_first: "Semgrep first, then CodeQL",
  codeql_first: "CodeQL first, then Semgrep",
  conflicts_first: "Review disagreements first",
  source_order: "Review in source order",
  pair: "Group as one candidate",
  hold: "Request human review",
  separate: "Keep separate",
  defer: "Defer severity",
  warning: "Warning",
  note: "Note",
  error: "Error",
  no_mapping: "No supported ASVS mapping",
  manual_review: "Request manual ASVS review",
  request_evidence: "Request applicability evidence",
};
type Step = {
  job?: string;
  model: string;
  focus: string;
  durationMs: number;
  inferenceId: string;
  allowed: string[];
  input: Record<string, unknown>;
};
type Evidence = {
  items: Observation[];
  revision: string;
  hashes: Record<string, string>;
  partial?: boolean;
  elapsed?: number;
  timings?: Record<string, number>;
  runId?: string;
};
const modes = {
  live: "Live Java",
  course: "OWASP Benchmark",
  juliet: "Juliet Test Suite",
  import: "Import SARIF",
  archive: "Java archive",
};
type Mode = keyof typeof modes;
async function launch(first: Step, progress: (msg: string) => void) {
  if (!first.job)
    throw Error("The server did not start the tool run. Reload and retry.");
  const start = Date.now();
  while (Date.now() - start < 350000) {
    await new Promise((resolve) => setTimeout(resolve, 2500));
    const job = await request<{
      state: string;
      tool?: string;
      evidence?: Evidence;
    }>("/api/operations/github.classroom?run=" + encodeURIComponent(first.job));
    if (job.state === "complete" && job.evidence) return job.evidence;
    if (job.state === "failed")
      throw Error(
        (job.tool === "semgrep" ? "Semgrep" : "CodeQL") +
          " did not produce a verified report. Retry or select Java archive.",
      );
    progress(
      "Running " +
        (job.state === "codeql"
          ? "CodeQL"
          : job.state === "semgrep"
            ? "Semgrep"
            : "tools") +
        " on Example.java",
    );
  }
  throw Error("The tool run timed out. Try the Java archive.");
}
function Juliet() {
  const tp = 34,
    fp = 0,
    fn = 17,
    tn = 96;
  const metrics = [
    ["True positives", tp],
    ["False negatives", fn],
    ["True negatives", tn],
    ["False positives", fp],
  ];
  return (
    <section className="lab-results">
      <span className="lab-caption">HISTORICAL RESULTS · JULIET JAVA 1.3</span>
      <h2>Juliet Test Suite</h2>
      <p>
        The recorded Semgrep and PMD evaluations covered 51 Java files in the
        CWE-328 subset. Each tool reported the following totals across annotated
        locations.
      </p>
      <div className="lab-stat">
        {metrics.map(([name, value]) => (
          <div key={name}>
            <strong>{value}</strong>
            <p>{name}</p>
          </div>
        ))}
      </div>
      <h3>
        Precision {((100 * tp) / (tp + fp)).toFixed(0)}% · Recall{" "}
        {((100 * tp) / (tp + fn)).toFixed(1)}% · F1{" "}
        {((2 * tp) / (2 * tp + fp + fn)).toFixed(2)}
      </h3>
      <p>
        Totals alone cannot establish agreement on individual lines. No fresh
        analysis runs on this tab. Use Import SARIF to review two reports from
        the same revision.
      </p>
    </section>
  );
}
async function imported(files: File[], revision: string): Promise<Evidence> {
  if (
    files.length !== 2 ||
    !revision.trim() ||
    files.some((f) => f.size > 8000000)
  )
    throw Error(
      "Select two reports up to 8 MB each and identify the common revision.",
    );
  const hashes: Record<string, string> = {},
    items: Observation[] = [];
  let partial = false;
  for (const f of files) {
    const buf = await f.arrayBuffer();
    const hash = Array.from(
      new Uint8Array(await crypto.subtle.digest("SHA-256", buf)),
      (x) => x.toString(16).padStart(2, "0"),
    ).join("");
    const report = readEvidence(new TextDecoder().decode(buf));
    if (
      report.tools.length !== 1 ||
      Object.values(hashes).includes(hash) ||
      Object.keys(hashes).some(
        (t) => t.toLowerCase() === report.tools[0].toLowerCase(),
      )
    )
      throw Error("Use one report per distinct tool.");
    Object.defineProperty(hashes, report.tools[0], {
      value: hash,
      enumerable: true,
    });
    items.push(...report.items.map((i) => ({ ...i, reportSha256: hash })));
    partial ||= report.partial || !!report.unlocated;
  }
  return { items, hashes, partial, revision };
}

export function Arbitration() {
  const params = new URLSearchParams(location.search);
  const [mode, setMode] = useState<Mode>(
      params.get("mode") === "import" ? "import" : "live",
    ),
    [control, setControl] = useState(false);
  const [files, setFiles] = useState<File[]>([]),
    [revision, setRevision] = useState(() => {
      const sha = params.get("revision") ?? "";
      return /^[0-9a-f]{40}$/.test(sha) ? sha : "";
    });
  const [steps, setSteps] = useState<Step[]>([]),
    [evidence, setEvidence] = useState<Evidence>();
  const [progress, setProgress] = useState(""),
    [error, setError] = useState(""),
    [index, setIndex] = useState(0);
  const [decision, setDecision] = useState("Pending"),
    [reason, setReason] = useState("");
  const busy = !!progress;
  const panel = useRef<HTMLDivElement>(null);
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    if (!busy) return;
    const started = Date.now();
    const timer = setInterval(
      () => setElapsed(Math.floor((Date.now() - started) / 1000)),
      1000,
    );
    return () => clearInterval(timer);
  }, [busy]);

  const [filter, setFilter] = useState("");
  const [onlyDisagreements, restrict] = useState(false);
  function reset() {
    setFilter("");
    restrict(false);
    setSteps([]);
    setEvidence(undefined);
    setIndex(0);
    setError("");
    setDecision("Pending");
    setReason("");
  }
  function ordered(data: Evidence, first: string) {
    const groups = groupEvidence(data.items);
    if (first === "source_order")
      groups.sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line);
    return groups;
  }
  async function run(selected?: number) {
    setElapsed(0);
    requestAnimationFrame(() =>
      panel.current?.scrollIntoView({ block: "center" }),
    );
    const reuse = selected !== undefined && evidence && steps.length;
    const log: Step[] = reuse ? [steps[0]] : [];
    let active = true;
    async function ask(role: string, fields: Record<string, unknown> = {}) {
      const input = {
        role,
        mode: mode === "course" ? "archive" : mode,
        ...fields,
      };
      setProgress(roles[log.length] + " · Waiting for Qwen");
      try {
        const response = await post<Step>(
          "/api/operations/github.advice",
          input,
        );
        if (!active) throw Error("Run cancelled");
        const step = { ...response, input };
        log.push(step);
        setSteps([...log]);
        return step;
      } catch (e) {
        if (e instanceof ApiError) {
          if (e.status === 401 || e.status === 403)
            throw Error("Session expired. Sign in and run again.");
          if (
            e.status === 429 &&
            typeof e.detail === "string" &&
            e.detail.includes("in progress")
          )
            throw Error(
              "Another Java run is active. Wait for it to finish and retry.",
            );
          if (e.status === 504 || !e.status)
            throw Error(
              "Qwen did not respond in time. Check your connection and retry.",
            );
        }
        throw Error(
          e instanceof ApiError && e.status === 429
            ? "Qwen is busy or rate limited. Retry in a few minutes."
            : "The model did not return a decision. Retry this case.",
        );
      }
    }
    try {
      if (!reuse) reset();
      else {
        setIndex(selected!);
        setSteps(log.slice());
        setDecision("Pending");
        setReason("");
        setError("");
      }
      let data: Evidence;
      if (reuse) data = evidence!;
      else if (mode === "live") {
        const first = await ask("launch", { control });
        data = await launch(first, setProgress);
      } else {
        setProgress("Reading reports");
        data =
          mode === "archive"
            ? consolePair
            : mode === "course"
              ? {
                  items: coursePairs,
                  hashes: Object.fromEntries(
                    coursePairs.map((i) => [i.tool, i.reportSha256]),
                  ),
                  revision: "OWASP · archived subset",
                }
              : await imported(files, revision);
        await ask("launch");
      }
      setEvidence(data);
      const group = ordered(data, log[0].focus)[selected ?? 0];
      if (!group) return;
      if (group.items.length > 16)
        throw Error("This location exceeds the 16-observation review limit.");
      const consoleRules =
        group.items.length === 2 &&
        group.items.some(
          (i) =>
            i.rule === "classroom-console" && /^semgrep( oss)?$/i.test(i.tool),
        ) &&
        group.items.some(
          (i) =>
            i.rule === "java/penguin-classroom-console" &&
            /^codeql$/i.test(i.tool),
        );
      const fields = {
        levels: group.items.map((i) => i.level),
        partial: !!data.partial,
        same_site:
          new Set(group.items.map((i) => i.tool.toLowerCase())).size ===
            group.items.length && group.items.length > 1,
        family: consoleRules
          ? "console"
          : courseMapping(group)
            ? "course"
            : "unknown",
      };
      const identity = await ask("deduplicate", fields);
      const relation = { ...fields, relationship: identity.focus };
      const severity = await ask("severity", relation);
      await ask("asvs", {
        ...relation,
        priority: severity.focus === "hold" ? "defer" : severity.focus,
      });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      active = false;
      setProgress("");
    }
  }
  const groups = evidence ? ordered(evidence, steps[0]?.focus) : [],
    group = groups[index];
  const conflicts = groups.filter((g) => g.disagreement).length;
  const matches = groups
    .map((g, i) => ({ g, i }))
    .filter(
      ({ g }) =>
        (!onlyDisagreements || g.disagreement) &&
        g.path.toLowerCase().includes(filter.toLowerCase()),
    );
  const ref = group && courseMapping(group);
  const recommendation = group && recommend(group);
  const summary =
    group && steps.length === 4
      ? [
          group.path +
            ":" +
            group.line +
            " · " +
            group.items.map((i) => i.tool + " " + i.level).join(" / ") +
            ".",
          labels[steps[1].focus] +
            ". Proposed triage: " +
            labels[steps[2].focus] +
            ".",
          labels[steps[3].focus] +
            ". " +
            (ref
              ? ref.reference + " remains unverified. " + ref.question
              : mode === "live" || mode === "archive"
                ? "Console output is a style observation. No ASVS violation is established."
                : "No approved mapping supplied."),
        ].join(" ")
      : "";
  function download() {
    const payload = {
      mode,
      exportedAt: new Date().toISOString(),
      evidence,
      steps,
      selectedLocation: index,
      summary,
      ref,
      decision,
      reason,
    };
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([JSON.stringify(payload, null, 2)], {
        type: "application/json",
      }),
    );
    a.download = "penguin-arbitration.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }
  return (
    <div className="page lab">
      <header className="repo-intro lab-banner">
        <div>
          <span className="polar-kicker">PROJECT 24 · ORCHESTRATED SAST</span>
          <h1>Code compliance audit</h1>
          <p>
            Compare what two tools reported. Review the AI proposal, then record
            your own decision.
          </p>
        </div>
      </header>
      <section className="lab-picker">
        <div className="audit-intro">
          <h2>1. Choose what to review</h2>
          <p>
            Choose <b>Import SARIF</b> for your own analyzer reports or{" "}
            <b>Live Java</b> to run both tools on the included example. OWASP
            and Juliet use saved results.
          </p>
          <Link to="/repositories">
            Only have a repository or folder? Start with a project review →
          </Link>
        </div>
        <nav aria-label="Audit source">
          {(Object.keys(modes) as Mode[]).map((key) => (
            <button
              type="button"
              key={key}
              aria-pressed={key === mode}
              disabled={busy}
              onClick={() => {
                if (key !== mode) {
                  reset();
                  setMode(key);
                }
              }}
            >
              {modes[key]}
            </button>
          ))}
        </nav>
        {mode === "juliet" ? (
          <Juliet />
        ) : (
          <div className="lab-start">
            <div>
              {mode === "live" || mode === "archive" ? (
                <>
                  <span className="lab-caption">
                    {mode === "live" ? "SERVER RUN" : "SAVED REPORTS"} · SEMGREP
                    + CODEQL
                  </span>
                  <h2>2. Check a Java print statement</h2>
                  <p>
                    {mode === "live"
                      ? "Semgrep and CodeQL will check Example.java for console output. CodeQL uses a prepared database. Try the negative control to remove the print statement and compare the outcome."
                      : "Compare two previous reports. Only the AI roles run again."}
                  </p>
                  <details>
                    <summary>View Example.java</summary>
                    <pre>
                      class Example {"{"} void greet() {"{"}{" "}
                      {control && mode === "live"
                        ? ""
                        : 'System.out.println("Hello");'}{" "}
                      {"} }"}
                    </pre>
                  </details>
                  {mode === "live" && (
                    <label className="lab-switch">
                      <input
                        type="checkbox"
                        disabled={busy}
                        checked={control}
                        onChange={(e) => {
                          reset();
                          setControl(e.target.checked);
                        }}
                      />{" "}
                      Negative control · omit the print statement
                    </label>
                  )}
                </>
              ) : mode === "course" ? (
                <>
                  <span className="lab-caption">
                    SAVED REPORTS · SEMGREP + PMD
                  </span>
                  <h2>8 disagreements across 42 locations</h2>
                  <p>
                    Review one case at a time from OWASP Benchmark. The agents
                    use existing findings and check whether there is enough
                    evidence for ASVS.
                  </p>
                </>
              ) : (
                <>
                  <span className="lab-caption">
                    YOUR REPORTS · SARIF 2.1.0
                  </span>
                  <h2>2. Choose two reports from the same commit</h2>
                  <p>
                    SARIF files contain results from code analysis tools. Select
                    two files from different tools, up to 8 MB each. The files
                    stay in the browser. Qwen receives structured details about
                    one location at a time.
                  </p>
                  <label>
                    Report files · {files.length} of 2 selected
                    <input
                      type="file"
                      multiple
                      disabled={busy}
                      onChange={(e) => {
                        reset();
                        setFiles(Array.from(e.target.files ?? []));
                      }}
                    />
                  </label>
                  <label>
                    Commit or revision shared by both reports
                    <input
                      type="text"
                      placeholder="Commit or revision"
                      value={revision}
                      disabled={busy}
                      onChange={(e) => {
                        reset();
                        setRevision(e.target.value);
                      }}
                    />
                  </label>
                  <p>
                    Confirm that the reports match this revision. Penguin uses
                    the label you provide.
                  </p>
                  {files.map((f, i) => (
                    <p key={i}>
                      {f.name} · {(f.size / 1000000).toFixed(2)} MB
                    </p>
                  ))}
                </>
              )}
            </div>
            <div className="lab-go">
              <button
                disabled={
                  busy ||
                  (mode === "import" &&
                    (files.length !== 2 || !revision.trim()))
                }
                className="access-primary"
                onClick={() => run()}
              >
                {busy
                  ? "In progress…"
                  : mode === "live"
                    ? "Run tools and agents"
                    : "Run agents on reports"}
              </button>
              <p role="status">
                {progress ||
                  (mode === "import" && files.length !== 2
                    ? "Select exactly two report files to continue."
                    : mode === "import" && !revision.trim()
                      ? "Enter a revision to continue."
                      : "Follow the four roles below. You make the final decision.")}
              </p>
            </div>
          </div>
        )}
      </section>
      <div ref={panel} className="audit-feedback">
        {(busy || evidence) && (
          <section role="status" className="quality-panel">
            <small>
              {mode === "live" ? "LIVE JAVA" : "REPORT REVIEW"} · {steps.length}
              /4 QWEN RESPONSES · {elapsed} s
            </small>
            <h2>
              {busy
                ? progress
                : error
                  ? "Review interrupted"
                  : group
                    ? "Your decision is needed"
                    : "No observations to review"}
            </h2>
            {busy && (
              <progress
                aria-label="AI responses received"
                max={4}
                value={steps.length}
              />
            )}
            {busy && mode === "live" && !evidence && (
              <p>
                Keep this tab open. Both tools run on the server. A run usually
                takes about a minute and may take longer.
              </p>
            )}
            {group && (
              <p>
                <b>
                  {group.path} · line {group.line}
                </b>{" "}
                ·{" "}
                {group.items
                  .map((item) => item.tool + " (" + item.level + ")")
                  .join(" · ")}
              </p>
            )}
            {summary && (
              <>
                <p>{summary}</p>
                <a href="#human-review">Choose your decision and export ↓</a>
              </>
            )}
            {evidence && !group && (
              <p>
                There is no location for the other three roles to review. Check
                the coverage details below.
              </p>
            )}
          </section>
        )}
        {error && (
          <p role="alert">
            {error}{" "}
            {group && !busy && (
              <button className="access-primary" onClick={() => run(index)}>
                Retry with these results
              </button>
            )}
          </p>
        )}
      </div>
      {mode !== "juliet" && (
        <div className="audit-intro">
          <h2>3. Follow the four AI roles</h2>
          <p>
            Each role asks the same Qwen model to choose from a limited set of
            actions. Open a model trace to see the inputs, choices and time
            taken.
          </p>
        </div>
      )}
      {mode !== "juliet" && (
        <section className="lab-roles">
          {roles.map((r, i) => (
            <article
              key={r}
              className={
                steps[i]
                  ? "finished"
                  : busy &&
                      steps.length === i &&
                      !progress.startsWith("Running")
                    ? "working"
                    : ""
              }
            >
              <small>
                0{i + 1} ·{" "}
                {steps[i]
                  ? (steps[i].durationMs / 1000).toFixed(1) + " s"
                  : busy &&
                      steps.length === i &&
                      !progress.startsWith("Running")
                    ? "Qwen …"
                    : evidence && !group
                      ? "No case"
                      : error
                        ? "Stopped"
                        : "Waiting"}
              </small>
              <h3>
                {
                  [
                    "Plan the review",
                    "Group observations",
                    "Choose priority",
                    "Check compliance evidence",
                  ][i]
                }
              </h3>
              <small>{r}</small>
              <p>{tasks[i]}</p>
              {steps[i] && (
                <>
                  <strong>{labels[steps[i].focus]}</strong>
                  <details>
                    <summary>Model trace</summary>
                    <pre>{JSON.stringify(steps[i], null, 2)}</pre>
                  </details>
                </>
              )}
            </article>
          ))}
        </section>
      )}
      {evidence && (
        <section className="lab-results">
          <div className="lab-heading">
            <h2>Analyzer results</h2>
            <span>
              {evidence.elapsed
                ? evidence.elapsed + " s · Server run"
                : "Imported evidence"}
            </span>
          </div>
          <div className="lab-stat">
            {Object.keys(evidence.hashes).map((name) => (
              <div key={name}>
                <strong>
                  {evidence.items.filter((i) => i.tool === name).length}
                </strong>
                <p>
                  {name === "semgrep"
                    ? "Semgrep"
                    : name === "codeql"
                      ? "CodeQL"
                      : name}
                  {evidence.timings?.[name] != null
                    ? " · " + evidence.timings[name] + " s"
                    : ""}
                </p>
              </div>
            ))}
            <div>
              <strong>{groups.length}</strong>
              <p>{groups.length === 1 ? "Location" : "Locations"}</p>
            </div>
            <div>
              <strong>{conflicts}</strong>
              <p>{conflicts === 1 ? "Disagreement" : "Disagreements"}</p>
            </div>
          </div>
          <details>
            <summary>Source and report hashes</summary>
            <p>Source · {evidence.revision}</p>
            {Object.entries(evidence.hashes).map(([name, hash]) => (
              <p key={name}>
                {name} · {hash}
              </p>
            ))}
          </details>
          {evidence.partial && (
            <p role="alert">
              Incomplete coverage. Some results failed or lacked locations.
            </p>
          )}
          {!groups.length && (
            <p>
              No located observations. The remaining roles have no case to
              arbitrate. This does not establish compliance.
            </p>
          )}
          {groups.length > 1 && (
            <>
              <h3>
                Find a case · {matches.length} of {groups.length} locations
              </h3>
              <label>
                Filter by folder or file
                <input
                  type="search"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  placeholder="For example, src/main"
                />
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={onlyDisagreements}
                  onChange={(e) => restrict(e.target.checked)}
                />{" "}
                Only show disagreements
              </label>
              <p>
                Filters change the list only. Export your current decision
                before selecting another case.
              </p>
              <label>
                Case to arbitrate · changing it runs roles 2–4
                <select
                  value={matches.some((m) => m.i === index) ? index : ""}
                  disabled={busy || !matches.length}
                  onChange={(e) => run(Number(e.target.value))}
                >
                  <option disabled value="">
                    {matches.length
                      ? "Select a matching case"
                      : "No matching cases"}
                  </option>
                  {matches.map(({ g, i }) => (
                    <option key={i} value={i}>
                      {g.path}:{g.line} {g.disagreement ? "· Disagreement" : ""}
                    </option>
                  ))}
                </select>
              </label>
            </>
          )}
          {group && (
            <>
              <h3>
                {group.path} · line {group.line}
              </h3>
              {group.items.map((item, i) => (
                <div key={i} className="lab-row">
                  <b>{item.tool}</b>
                  <span>
                    {item.rule}
                    <br />
                    {item.message}
                  </span>
                  <strong>{item.level}</strong>
                </div>
              ))}
              <p>
                Rule-based priority · {recommendation.priority}.{" "}
                {recommendation.explanation}
              </p>
            </>
          )}
          {summary && (
            <>
              <h2 id="human-review">4. Decide and export</h2>
              <p>{summary}</p>
              {ref && <a href={ref.source}>ASVS reference ↗</a>}
              <p>
                ASVS is a checklist for application security. If the evidence is
                too limited to judge a requirement, choose Request evidence. Use
                Override to explain a different conclusion.
              </p>
              <label>
                Human decision
                <select
                  value={decision}
                  onChange={(e) => setDecision(e.target.value)}
                >
                  {[
                    "Pending",
                    "Accept recommendation",
                    "Override",
                    "Request evidence",
                  ].map((d) => (
                    <option key={d}>{d}</option>
                  ))}
                </select>
              </label>
              <label>
                Supporting evidence
                <textarea
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  maxLength={4000}
                />
              </label>
            </>
          )}
          <button
            className="access-primary"
            disabled={busy || (decision !== "Pending" && !reason.trim())}
            onClick={download}
          >
            Export evidence and decisions
          </button>
          {decision !== "Pending" && !reason.trim() && (
            <p>Record your reason before exporting.</p>
          )}
          <p>Export before switching cases. Decisions stay in this tab.</p>
        </section>
      )}
    </div>
  );
}
