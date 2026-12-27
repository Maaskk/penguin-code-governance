import { Link } from "react-router-dom";
import { folderChecks, folderSummary } from "../lib/projectFiles";
import { ActionsHistory } from "./ActionsHistory";
import githubMark from "../assets/github-mark.svg";
import { Icon } from "../ui/icons";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError, post, request, useResource } from "../lib/api";
import { contractError } from "../lib/operationApi";
import "./repository-audit.css";

const base = "/api/operations/github.";
type Run = {
  id: number;
  workflow_id: number;
  name: string;
  head_sha: string;
  created_at: string;
  status: string;
  conclusion: string | null;
};
type Evidence = { name: string; branch: string; runs: Run[] };
type Check = {
  name: string;
  status: "passed" | "failed" | "incomplete";
  detail: string;
};
type Inventory = {
  name: string;
  commit: string;
  paths: string[];
  checks: Check[];
};
const stages = [
  "Pick a check",
  "Assess evidence",
  "Choose next step",
  "Recommend a decision",
];
type Choice = {
  model: string;
  durationMs: number;
  inferenceId: string;
  focus: string;
  allowed: string[];
};
const choices: Record<string, string> = {
  readme: "Project overview",
  tests: "Test files",
  ci: "CI configuration",
  metadata: "Dependency metadata",
  documentation: "README content",
  scripts: "npm scripts",
  lockfile: "npm lockfile",
  verify: "The check passed. Verify what it covers.",
  missing: "Evidence is missing or unavailable.",
  broken: "A project check failed.",
  limited: "The available files cannot establish full coverage.",
  request_proof:
    "Ask for a test result or supporting document for this commit.",
  correct: "Fix the failed check and repeat the review.",
  confirm_scope:
    "Confirm whether the missing evidence applies to this project.",
  verify_revision:
    "Match this commit to a completed test run before accepting.",
  "follow-up": "Request follow-up",
  open: "Keep open for review",
};
function checkSummary(checks: Check[]) {
  const keys = ["readme", "tests", "ci", "metadata"];
  const result: Record<string, string> = {};
  checks.forEach((c, i) => {
    const key =
      keys[i] ??
      (/README/.test(c.name)
        ? "documentation"
        : /lock/.test(c.name)
          ? "lockfile"
          : "scripts");
    result[key] = c.status;
  });
  return result;
}
type Report = {
  reviews?: Choice[];

  folders?: ReturnType<typeof folderSummary>;
  fileCount?: number;
  name: string;
  revision: string;
  source: string;
  created: string;
  checks: Check[];
  trace: string[];
  runs: Run[];
};
const actions = {
  scope:
    "Check whether the evidence covers the changed files and all required jobs.",
  owner: "Assign a reviewer and record who will verify the next result.",
  revision:
    "Confirm the revision and compare the next run against this report.",
};
type Advice = {
  durationMs?: number;
  model: string;
  focus: keyof typeof actions;
};

function GitHubMark({ size = 20 }: { size?: number }) {
  return (
    <img
      className="gh-logo"
      src={githubMark}
      width={size}
      height={size}
      alt=""
    />
  );
}

export function GithubLogin({ divider = false }: { divider?: boolean }) {
  const status = useResource<{ enabled: boolean }>(base + "status");
  return (
    <>
      {new URLSearchParams(location.search).has("github") && (
        <p role="alert">GitHub sign-in did not finish. Please try again.</p>
      )}
      {status.error && (
        <p role="alert">
          Couldn’t check GitHub sign-in.{" "}
          <button type="button" onClick={status.reload}>
            Try again
          </button>
        </p>
      )}
      {status.data && !status.data.enabled && !divider && (
        <p role="status">
          GitHub connection is unavailable. Select Local project folder to
          continue.
        </p>
      )}
      {status.data?.enabled && (
        <>
          <a className="penguin-github" href={base + "start"}>
            <GitHubMark />
            Continue with GitHub
          </a>
          {divider && <div className="gh-divider">or use your password</div>}
        </>
      )}
    </>
  );
}

function AccessSteps({ index }: { index: number }) {
  const steps = [
    ["Sign in to GitHub", "Confirm your identity"],
    ["Grant access", "Install Penguin on selected repositories"],
    ["Select a repository", "Read existing workflow results"],
  ];
  return (
    <aside className="access-steps" aria-label="GitHub setup">
      <h3>GitHub setup</h3>
      <ul>
        {steps.map(([name, detail], i) => (
          <li
            key={name}
            aria-current={i === index ? "step" : undefined}
            data-done={i < index}
          >
            <span>{i < index ? <Icon name="check" size={16} /> : i + 1}</span>
            <div>
              <strong>{name}</strong>
              <small>{i === 0 && index > 0 ? "Signed in" : detail}</small>
            </div>
          </li>
        ))}
      </ul>
    </aside>
  );
}

function ScopeTable({
  folders,
}: {
  folders: ReturnType<typeof folderSummary>;
}) {
  const [term, filter] = useState("");
  const [limit, show] = useState(10);
  const rows = folders.filter((f) =>
    f.name.toLowerCase().includes(term.toLowerCase()),
  );
  return (
    <details className="scope-breakdown">
      <summary>Explore {folders.length} folder groups</summary>
      <p>
        Files are grouped by the first two directories. Counts reflect file
        names only. A shared test suite can cover several folders.
      </p>
      <label>
        Find a folder
        <input
          type="search"
          placeholder="For example, services/api"
          value={term}
          onChange={(e) => {
            filter(e.target.value);
            show(10);
          }}
        />
      </label>
      <table>
        <thead>
          <tr>
            <th>Folder</th>
            <th>Files</th>
            <th>Tests</th>
            <th>Manifests</th>
          </tr>
        </thead>
        <tbody>
          {rows.slice(0, limit).map((f) => (
            <tr key={f.name}>
              <td>{f.name}</td>
              <td>{f.files}</td>
              <td>{f.tests}</td>
              <td>{f.manifests}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {!rows.length && <p>No folders match. Try another name.</p>}
      {rows.length > limit && (
        <button className="button" onClick={() => show(limit + 25)}>
          Show more folders
        </button>
      )}
    </details>
  );
}
function workflowChecks(runs: Run[]): Check[] {
  const seen = new Set<number>();
  return runs
    .filter((r) => {
      if (seen.has(r.workflow_id)) return false;
      seen.add(r.workflow_id);
      return true;
    })
    .map((r) => ({
      name: r.name,
      status:
        r.conclusion === "success"
          ? "passed"
          : r.conclusion === "failure" || r.conclusion === "timed_out"
            ? "failed"
            : "incomplete",
      detail:
        "Run #" +
        r.id +
        " · " +
        (r.conclusion || r.status) +
        " · " +
        r.created_at,
    }));
}

function outcome(rows: Check[]) {
  if (!rows.length) return "empty";
  if (rows.some((r) => r.status === "failed")) return "failed";
  return rows.some((r) => r.status === "incomplete") ? "incomplete" : "passed";
}
const explanations = {
  empty:
    "No matching workflow runs were returned. Check the default branch and workflow permissions.",
  incomplete:
    "Some evidence is missing or unfinished. Verify the items below before deciding.",
  failed:
    "At least one workflow failed. Review its log and repeat the relevant test after the fix.",
  passed:
    "All listed checks passed within this scope. Review coverage before accepting.",
};
function explain(check: Check, index: number) {
  if (check.status !== "passed")
    return check.status === "failed"
      ? "The document check failed. Review the detail above before accepting."
      : "This check is unresolved. Confirm the location or supply evidence before deciding.";
  return (
    [
      "A README was found. Check whether someone new can follow the setup instructions.",
      "Test files exist. You still need a test run for this commit to know if they pass.",
      "Automation is configured. Compare the latest workflow result with this revision.",
      "The project declares dependencies. This check does not verify their safety.",
    ][index] ??
    (check.name === "README content"
      ? "The README contains text. Its instructions still need human review."
      : check.name === "npm scripts"
        ? "The listed scripts are available. They were not executed."
        : "The root dependency declarations match. This check covers only the listed metadata.")
  );
}
function Review({
  report,
  askAgents,
  thinking,
}: {
  report: Report;
  askAgents: (r: Report) => void;
  thinking: string;
}) {
  const [decision, setDecision] = useState("open");
  const [note, setNote] = useState("");
  const [advice, setAdvice] = useState<Advice>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const concern = outcome(report.checks);
  async function suggest() {
    setBusy(true);
    setError("");
    setAdvice(undefined);
    try {
      setAdvice(await post<Advice>(base + "advice", { concern, decision }));
    } catch (err) {
      const status = err instanceof ApiError ? err.status : 0;
      setError(
        status === 429
          ? "Qwen is busy or the request limit was reached. Try again shortly."
          : status === 504
            ? "Qwen timed out. Try again."
            : status === 401 || status === 403
              ? "Sign in again to request advice."
              : "Qwen could not respond. Try again or continue with the checks below.",
      );
    } finally {
      setBusy(false);
    }
  }
  function download() {
    const data = {
      ...report,
      concern,
      summary:
        report.fileCount == null
          ? explanations[concern]
          : "Project file checks only. No project code or tests ran.",
      recommendations: report.reviews?.map((r, i) => ({
        step: stages[i],
        suggestion: choices[r.focus],
      })),
      decision,
      note,
      advice: advice
        ? { ...advice, recommendation: actions[advice.focus] }
        : null,
    };
    const link = document.createElement("a");
    link.href = URL.createObjectURL(
      new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
    );
    link.download = "penguin-review.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }
  return (
    <div className="ra-result" aria-live="polite">
      <h2>3. Review the evidence</h2>
      {report.fileCount != null && (
        <p>
          <a
            href="#review-ai"
            onClick={(e) => {
              e.preventDefault();
              document
                .getElementById("review-ai")
                ?.scrollIntoView({ block: "center" });
            }}
          >
            Go to AI review ↓
          </a>
        </p>
      )}
      <h3>{report.name}</h3>
      <p>Revision · {report.revision}</p>
      {report.source === "github" && (
        <p>
          {report.runs.length} past runs retrieved. {report.checks.length}{" "}
          latest workflow result(s) counted for this commit. This button only
          reads past runs. Choose Run project checks above for a fresh public
          file review.
        </p>
      )}
      {report.fileCount != null && (
        <p>
          {report.fileCount} files in scope ·{" "}
          {report.source === "public"
            ? "Penguin inspected the file list and supported root documents."
            : "File names only."}{" "}
          No project code or tests ran.
        </p>
      )}
      {
        <p>
          {report.fileCount != null
            ? report.checks.filter((r) => r.status === "passed").length +
              " of " +
              report.checks.length +
              " project checks passed."
            : explanations[concern]}
        </p>
      }
      {report.folders && <ScopeTable folders={report.folders} />}
      {report.checks.map((r, i) => (
        <div className="ra-row" key={i}>
          <strong>{r.name}</strong>
          <span className={"ra-" + r.status}>
            {report.fileCount != null && i < 4
              ? r.status === "passed"
                ? "Found"
                : "Not found"
              : r.status}
          </span>
          <small>{r.detail}</small>
          {report.fileCount != null && (
            <small className="check-meaning">{explain(r, i)}</small>
          )}
        </div>
      ))}
      {report.fileCount != null && (
        <div className="next-guide" id="review-ai">
          <h2>4. Ask the AI agents</h2>
          <p>
            Four Qwen calls use the check statuses above to pick a priority,
            evaluate the evidence, suggest a next step and recommend a decision.
            No source code or file names are sent to Qwen.
          </p>
          <button
            className="access-primary"
            type="button"
            disabled={!!thinking}
            onClick={() => askAgents(report)}
          >
            {thinking
              ? "Reviewing results…"
              : report.reviews
                ? "Run AI agents again"
                : "Run AI agents"}
          </button>
          <p role="status">
            {thinking ||
              (!report.reviews
                ? "AI has not run yet. You can also decide on your own."
                : report.reviews.length === 4
                  ? "Review complete. Your choice below is still yours to make."
                  : "AI review incomplete. Retry using the same checks.")}
          </p>
        </div>
      )}
      {report.reviews && (
        <section className="quality-panel">
          <small>
            PROJECT FILE REVIEW · {report.reviews.length}/4 QWEN RESPONSES
          </small>
          <h3>
            {report.checks.filter((c) => c.status === "passed").length} of{" "}
            {report.checks.length} checks passed
          </h3>
          <p>
            {report.checks.filter((c) => c.status === "failed").length} failed ·{" "}
            {report.checks.filter((c) => c.status === "incomplete").length}{" "}
            incomplete · {report.fileCount} files in scope
          </p>
          <p>
            Qwen first selects a failed check, then a missing check if nothing
            failed. When all checks pass, it picks one to verify.
          </p>
          <div className="quality-grid">
            {stages.map((stage, i) => {
              const step = report.reviews?.[i];
              return (
                <article key={stage}>
                  <small>
                    {i + 1} · {stage}
                  </small>
                  <strong>
                    {step ? choices[step.focus] : "No response yet"}
                  </strong>
                  {step && (
                    <small>
                      {step.model} · {(step.durationMs / 1000).toFixed(1)} s
                    </small>
                  )}
                </article>
              );
            })}
          </div>
          {report.reviews[0] && (
            <p>
              <b>Evidence for this choice</b> ·{" "}
              {
                report.checks.find(
                  (_, i) =>
                    Object.keys(checkSummary(report.checks))[i] ===
                    report.reviews?.[0]?.focus,
                )?.detail
              }
            </p>
          )}
          <p>
            Qwen reviews check statuses only. No project code ran. Your decision
            stays open until you choose below.
          </p>
        </section>
      )}
      <div className="next-guide">
        <h2>{report.fileCount != null ? "5" : "4"}. Decide what to do</h2>
        <p>
          Use <b>Follow-up</b> if a check needs more evidence. Choose{" "}
          <b>Accepted</b> only for the checks you verified. Finding test files
          does not tell you if tests passed.
        </p>
        {report.reviews?.[3] && (
          <button
            className="button"
            type="button"
            onClick={() => setDecision(report.reviews![3].focus)}
          >
            Use Qwen’s suggestion · {choices[report.reviews[3].focus]}
          </button>
        )}
      </div>
      <label>
        Review decision
        <select
          value={decision}
          disabled={busy}
          onChange={(e) => {
            setDecision(e.target.value);
            setAdvice(undefined);
            setError("");
          }}
        >
          {["open", "accepted", "deferred", "follow-up"].map((d) => (
            <option value={d} key={d}>
              {d[0].toUpperCase() + d.slice(1)}
            </option>
          ))}
        </select>
      </label>
      <label>
        Supporting evidence
        <textarea
          rows={2}
          value={note}
          maxLength={4000}
          onChange={(e) => setNote(e.target.value)}
          placeholder="What did you verify? What remains open?"
        />
      </label>
      {report.source === "github" && (
        <p>
          These checks use fixed rules. Ask Qwen separately to suggest a
          follow-up from the overall result and your decision. Export before
          leaving to keep this review.
        </p>
      )}
      <p>
        Download the JSON file to keep your choice, notes and results. This
        review is cleared when you leave.
      </p>
      <div className="ra-actions">
        {report.source === "github" && (
          <button
            type="button"
            className="button"
            disabled={busy}
            onClick={suggest}
          >
            {busy
              ? "Asking Qwen… Allow up to a minute."
              : "Ask Qwen for a next step"}
          </button>
        )}
        <button type="button" className="button" onClick={download}>
          Export review JSON
        </button>
      </div>
      <div className="next-guide">
        <h3>Have two tool reports for this project?</h3>
        <p>
          Compare existing results from different analyzers. Choose the same
          commit for both reports. Keep this page open while you review them.
        </p>
        <Link
          target="_blank"
          rel="noopener"
          to={
            "/agents?audit=1&mode=import" +
            (/^[a-f0-9]{40}$/.test(report.revision)
              ? "&revision=" + report.revision
              : "")
          }
        >
          Compare reports with AI ↗
        </Link>
      </div>
      {advice && (
        <p role="status">
          <strong>{advice.model}</strong> · {actions[advice.focus]}{" "}
          {advice.durationMs
            ? "(" + (advice.durationMs / 1000).toFixed(1) + " s)"
            : ""}
        </p>
      )}
      {error && <p role="alert">{error}</p>}
    </div>
  );
}

export function RepositoryAudit({
  dependencies,
}: {
  dependencies?: ReactNode;
}) {
  const [accountPage, setAccountPage] = useState(1);
  const accounts = useResource<
    | { connected: false }
    | {
        connected: true;
        accounts: { id: number; login: string }[];
        install: string;
        more: boolean;
      }
  >(base + "installations?page=" + accountPage);
  const access = accounts.data?.connected ? accounts.data : undefined;
  const [chosenInstallation, setInstallation] = useState(0);
  const singleAccount =
    access && access.accounts.length === 1 && accountPage === 1 && !access.more;
  const installation =
    chosenInstallation || (singleAccount && access ? access.accounts[0].id : 0);
  const [page, setPage] = useState(1);
  const [repo, setRepo] = useState(0);
  const [files, setFiles] = useState<string[]>([]);
  const [project, setProject] = useState(
    () => new URLSearchParams(location.search).get("project") ?? "",
  );
  const [source, setSource] = useState("public");
  const direct = source === "public";

  const [checkingHistory, setCheckingHistory] = useState(false);
  const waitingForAccess = useRef(false);
  const connected = !!access;
  const hasAccess = !!access?.accounts.length;
  const [trace, setTrace] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<Report>();
  const [error, setError] = useState("");
  const query = "?installation=" + installation + "&page=" + page;
  const repos = useResource<{
    repos: { id: number; name: string; branch: string }[];
    more: boolean;
  }>(
    source === "github" && installation ? base + "repositories" + query : null,
  );
  function reset() {
    setReport(undefined);
    setTrace([]);
    setError("");
  }
  function refreshAccess() {
    waitingForAccess.current = false;
    reset();
    setSource("github");
    setInstallation(0);
    setRepo(0);
    setPage(1);
    repos.reload();
    if (accountPage === 1) accounts.reload();
    else setAccountPage(1);
  }
  useEffect(() => {
    function onReturn() {
      if (
        waitingForAccess.current &&
        !document.hidden &&
        source === "github" &&
        !busy
      )
        refreshAccess();
    }
    window.addEventListener("focus", onReturn);
    document.addEventListener("visibilitychange", onReturn);
    return () => {
      window.removeEventListener("focus", onReturn);
      document.removeEventListener("visibilitychange", onReturn);
    };
  }, [accountPage, accounts.reload, source, busy, repos.reload]);
  const [phase, setPhase] = useState("");
  const livePanel = useRef<HTMLDivElement>(null);
  function showProgress() {
    requestAnimationFrame(() =>
      livePanel.current?.scrollIntoView({ block: "center" }),
    );
  }
  async function audit(liveName?: string) {
    const live = direct || !!liveName;
    const projectName = liveName ?? project.trim();
    if (liveName) {
      setProject(liveName);
      setSource("public");
      waitingForAccess.current = false;
    }
    if (live) {
      setPhase("Reading the default branch and project documents…");
      showProgress();
    }
    reset();
    setBusy(true);
    const log: string[] = [];
    function stage(message: string) {
      log.push(message);
      setTrace([...log]);
    }
    try {
      let name = "",
        revision = "",
        runs: Run[] = [],
        paths: string[] = [];
      let extra: Check[] = [];
      const local = source === "folder";
      const inventory = local || live;
      stage(
        live
          ? "Read default branch on GitHub"
          : local
            ? "Reading folder inventory"
            : "Read existing GitHub results",
      );
      if (local) {
        name = files[0].split("/")[0];
        revision = "Local snapshot";
        paths = files.map((f) => f.slice(f.indexOf("/") + 1));
      } else if (live) {
        const selected = projectName;
        if (
          !/^(?:https:\/\/github\.com\/)?[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,104}\/?$/i.test(
            selected,
          )
        ) {
          setError("Paste a public repository URL or enter owner/project.");
          return;
        }
        const snapshot = await request<Inventory>(
          base +
            "project?" +
            new URLSearchParams({
              repository: selected,
              inspect_files: "true",
            }),
        );
        name = snapshot.name;
        revision = snapshot.commit;
        paths = snapshot.paths;
        extra = snapshot.checks ?? [];
      } else {
        const result = await request<Evidence>(
          base + "evidence" + query + "&repo=" + repo,
        );
        name = result.name;
        runs = result.runs.sort(
          (a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id,
        );
        revision = result.branch + " · " + (runs[0]?.head_sha || "no runs");
      }
      if (inventory) {
        paths = [
          ...new Set(
            paths.filter(
              (path) =>
                !/(^|\/)(\.git|node_modules|\.venv|dist|vendor|build|target)\//.test(
                  path,
                ),
            ),
          ),
        ].sort();
        if (!paths.length) {
          setError(
            "No project files outside build and dependency folders. Choose another project.",
          );
          return;
        }
      }
      stage(
        inventory
          ? paths.length + " file paths in scope"
          : runs.length + " runs received",
      );
      const checks = inventory
        ? [...folderChecks(paths), ...extra]
        : workflowChecks(runs.filter((r) => r.head_sha === runs[0]?.head_sha));
      stage(
        checks.length +
          (checks.length === 1 ? " check · " : " checks · ") +
          outcome(checks),
      );
      stage("Ready for human review");
      const snapshot: Report = {
        name,
        revision,
        ...(inventory
          ? { fileCount: paths.length, folders: folderSummary(paths) }
          : {}),
        source: live ? "public" : source,
        created: new Date().toISOString(),
        checks,
        trace: log,
        runs,
      };
      setReport(snapshot);
      showProgress();
    } catch (e) {
      setError(
        source === "folder"
          ? "Choose a project with files outside build and dependency folders."
          : live && e instanceof ApiError && typeof e.detail === "string"
            ? e.detail
            : contractError(e),
      );
    } finally {
      setPhase("");
      setBusy(false);
    }
  }
  const [thinking, setThinking] = useState("");
  async function askAgents(snapshot: Report) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const reviews: Choice[] = [];
      setReport({ ...snapshot, reviews: [] });
      const data: Record<string, unknown> = {
        checks: checkSummary(snapshot.checks),
      };
      for (const [i, role] of [
        "focus",
        "coverage",
        "action",
        "decision",
      ].entries()) {
        setThinking("Qwen · " + (i + 1) + " of 4 · " + stages[i] + "…");
        try {
          const response = await post<Choice>(base + "advice", {
            ...data,
            role,
          });
          if (
            !response.allowed.includes(response.focus) ||
            !Object.hasOwn(choices, response.focus)
          )
            throw Error();
          reviews.push(response);
          data[role === "focus" ? "selected" : role] = response.focus;
          setReport({ ...snapshot, reviews: [...reviews] });
        } catch (e) {
          setError(
            "File checks complete. Qwen stopped at " +
              stages[i] +
              ". " +
              (e instanceof ApiError && e.status === 429
                ? "The model is busy or rate limited. Try again in five minutes."
                : "Retry the AI review below."),
          );
          break;
        }
      }
    } finally {
      setThinking("");
      setBusy(false);
    }
  }
  const ready = direct
    ? !!project.trim()
    : source === "folder"
      ? files.length > 0
      : !!repo && repos.data?.repos.some((r) => r.id === repo);
  const github = source === "github";
  function openPublicProject() {
    const selected = repos.data?.repos.find((r) => r.id === repo);
    setProject(selected?.name ?? "");
    waitingForAccess.current = false;
    reset();
    setSource("public");
  }
  return (
    <>
      <section className="repo-audit" aria-label="Project audit">
        <div className="review-guide">
          <h2>1. Choose your starting point</h2>
          <p>
            Use a public URL for a fresh review, a local folder for private
            code, or GitHub Actions to see past test runs. For an npm project,
            you can also check a lockfile.
          </p>
        </div>
        <div
          className="review-sources"
          role="group"
          aria-label="Evidence source"
        >
          {(["public", "github", "folder", "dependencies"] as const).map(
            (option) => {
              if (option === "dependencies" && !dependencies) return null;
              return (
                <button
                  type="button"
                  key={option}
                  aria-pressed={option === source}
                  disabled={busy || checkingHistory}
                  onClick={() => {
                    if (source !== option) {
                      waitingForAccess.current = false;
                      reset();
                      setSource(option);
                    }
                  }}
                >
                  {option === "public" ? (
                    <Icon name="repo" size={18} />
                  ) : option === "github" ? (
                    <GitHubMark size={18} />
                  ) : (
                    <Icon
                      name={option === "folder" ? "folder" : "deps"}
                      size={18}
                    />
                  )}
                  {option === "public"
                    ? "Public repository"
                    : option === "github"
                      ? "GitHub Actions"
                      : option === "folder"
                        ? "Local project folder"
                        : "npm dependencies"}
                </button>
              );
            },
          )}
        </div>
        {source === "dependencies" ? (
          dependencies
        ) : (
          <fieldset disabled={busy}>
            <div className="access-layout">
              <div className="access-form">
                {direct ? (
                  <>
                    <h2>2. Enter a public GitHub repository</h2>
                    <p>
                      Run checks on the latest commit. Read the results first,
                      then click Run AI agents. No GitHub Actions setup
                      required.
                    </p>
                    <label htmlFor="public-repo">GitHub repository</label>
                    <input
                      id="public-repo"
                      readOnly={checkingHistory}
                      type="text"
                      value={project}
                      placeholder="owner/project or https://github.com/owner/project"
                      maxLength={172}
                      autoCapitalize="none"
                      autoComplete="off"
                      spellCheck={false}
                      onChange={(e) => {
                        reset();
                        setProject(e.target.value);
                      }}
                      onKeyDown={(e) => {
                        if (
                          e.key === "Enter" &&
                          ready &&
                          !busy &&
                          !checkingHistory &&
                          !e.nativeEvent.isComposing
                        ) {
                          e.preventDefault();
                          audit();
                        }
                      }}
                    />
                    <p className="access-helper">
                      Penguin reads file names and checks root README.md,
                      package.json and package-lock.json when present. It never
                      executes project scripts.
                    </p>
                  </>
                ) : source === "folder" ? (
                  <>
                    <div className="audit-symbol">
                      <Icon name="folder" size={26} />
                    </div>
                    <h2>2. Choose your project folder</h2>
                    <p>
                      Check file names for documentation, tests, CI and
                      dependency manifests. Files stay in this browser. No
                      project code runs.
                    </p>
                    <label>
                      Project folder
                      <input
                        type="file"
                        multiple
                        {...{ webkitdirectory: "" }}
                        onChange={(e) => {
                          reset();
                          setSource("folder");
                          setFiles(
                            Array.from(
                              e.target.files || [],
                              (f) => f.webkitRelativePath,
                            ),
                          );
                        }}
                      />
                    </label>
                    {files.length > 0 && (
                      <p role="status">
                        {files[0].split("/")[0]} · {files.length} files selected
                      </p>
                    )}
                  </>
                ) : accounts.loading ? (
                  <p role="status">Checking GitHub access…</p>
                ) : accounts.error ? (
                  <>
                    <h2>Couldn’t load GitHub access</h2>
                    <p role="alert">{contractError(accounts.error)}</p>
                    <button
                      type="button"
                      className="button"
                      onClick={refreshAccess}
                    >
                      Try again
                    </button>
                  </>
                ) : !connected ? (
                  <>
                    <div className="audit-symbol">
                      <GitHubMark size={28} />
                    </div>
                    <h2>2. Connect your GitHub account</h2>
                    <p>
                      Sign in with GitHub, then choose the repositories you want
                      Penguin to review.
                    </p>
                    <GithubLogin />
                  </>
                ) : (
                  access && (
                    <>
                      {!hasAccess && (
                        <>
                          <div className="ra-connected">
                            <Icon name="check" size={15} /> Signed in to GitHub
                          </div>
                          <h2>2. Connect your first repository</h2>
                          <p role="status">
                            Choose the account that owns your project on GitHub.
                            Select <strong>Only select repositories</strong>,
                            pick your project and click <strong>Install</strong>
                            .
                          </p>
                        </>
                      )}
                      {hasAccess && (
                        <>
                          <h2>2. Choose a repository</h2>
                          <p>
                            Penguin reads existing workflow results on the
                            default branch. It checks up to 30 runs and shows
                            the latest run per workflow for the newest revision
                            it finds.
                          </p>
                        </>
                      )}
                      <div
                        className={
                          hasAccess ? "access-links" : "install-actions"
                        }
                      >
                        <a
                          className={
                            hasAccess ? "access-manage" : "access-primary"
                          }
                          href={access.install}
                          target="_blank"
                          rel="noopener noreferrer"
                          onClick={() => {
                            waitingForAccess.current = true;
                          }}
                        >
                          {hasAccess
                            ? "Manage access"
                            : "Install Penguin on GitHub"}
                          <Icon name="external" size={16} />
                        </a>
                        <button
                          className="access-refresh"
                          type="button"
                          onClick={refreshAccess}
                        >
                          <Icon name="refresh" size={16} /> Refresh access
                        </button>
                      </div>
                      {!hasAccess && (
                        <button
                          className="public-switch"
                          type="button"
                          onClick={openPublicProject}
                        >
                          Check a public repository without installing{" "}
                          <Icon name="chevron" size={15} />
                        </button>
                      )}
                      {!hasAccess && (
                        <p className="access-helper">
                          Come back to this tab after installation. Penguin will
                          check access automatically.
                        </p>
                      )}
                      {access.accounts.length > 0 && (
                        <label>
                          GitHub account
                          <select
                            value={installation}
                            onChange={(e) => {
                              reset();
                              setInstallation(Number(e.target.value));
                              setPage(1);
                              setRepo(0);
                            }}
                          >
                            {!singleAccount && (
                              <option value={0}>Select account</option>
                            )}
                            {access.accounts.map((a) => (
                              <option key={a.id} value={a.id}>
                                {a.login}
                              </option>
                            ))}
                          </select>
                        </label>
                      )}
                      {(access.more || accountPage > 1) && (
                        <button
                          className="button"
                          onClick={() => {
                            reset();
                            setInstallation(0);
                            setRepo(0);
                            setPage(1);
                            setAccountPage(access?.more ? accountPage + 1 : 1);
                          }}
                        >
                          {access.more ? "Next accounts" : "First accounts"}
                        </button>
                      )}
                      {repos.error && (
                        <p role="alert">
                          {contractError(repos.error)}{" "}
                          <button type="button" onClick={repos.reload}>
                            Retry
                          </button>
                        </p>
                      )}
                      {repos.loading && <p>Loading repositories…</p>}
                      {repos.data && (
                        <>
                          {!repos.data.repos.length && (
                            <p role="status">
                              No repositories are shared with this account.
                              Check the selected repositories on GitHub, then
                              refresh access.
                            </p>
                          )}
                          <label>
                            Repository
                            <select
                              value={repo}
                              onChange={(e) => {
                                reset();
                                setRepo(Number(e.target.value));
                              }}
                            >
                              <option value={0}>Select repository</option>
                              {repos.data.repos.map((r) => (
                                <option key={r.id} value={r.id}>
                                  {r.name} · {r.branch}
                                </option>
                              ))}
                            </select>
                          </label>
                          {(repos.data.more || page > 1) && (
                            <button
                              className="button"
                              onClick={() => {
                                reset();
                                setRepo(0);
                                setPage(repos.data?.more ? page + 1 : 1);
                              }}
                            >
                              {repos.data.more
                                ? "Next repositories"
                                : "First repositories"}
                            </button>
                          )}
                        </>
                      )}
                    </>
                  )
                )}
                <div className="project-commands">
                  {(direct || ready) && (
                    <button
                      type="button"
                      className="access-primary"
                      disabled={!ready || busy || checkingHistory}
                      onClick={() => audit()}
                    >
                      <Icon name="scan" size={17} />
                      {busy
                        ? "Reviewing…"
                        : direct
                          ? "Run project checks"
                          : github
                            ? "Review past runs"
                            : "Check folder"}
                    </button>
                  )}
                  {github && ready && (
                    <button
                      type="button"
                      className="access-primary"
                      onClick={() =>
                        audit(
                          repos.data?.repos.find((r) => r.id === repo)?.name,
                        )
                      }
                    >
                      Run project checks
                    </button>
                  )}
                  {direct && (
                    <ActionsHistory
                      onRun={audit}
                      key={project}
                      project={project}
                      setBusy={setCheckingHistory}
                    />
                  )}
                </div>
              </div>
              {github ? (
                <AccessSteps
                  index={!connected ? 0 : !hasAccess ? 1 : repo ? 3 : 2}
                />
              ) : (
                <aside className="access-steps local-scope">
                  <h3>{direct ? "What we check" : "Folder checks"}</h3>
                  <ul>
                    {[
                      "README",
                      "Test files",
                      "CI configuration",
                      "Dependency manifests",
                    ].map((name) => (
                      <li key={name}>
                        <Icon name="file" />
                        {name}
                      </li>
                    ))}
                  </ul>
                </aside>
              )}
            </div>
          </fieldset>
        )}
        <div ref={livePanel}>
          {phase && (
            <p role="status" className="quality-progress">
              {phase}
            </p>
          )}
          {error && <p role="alert">{error}</p>}
        </div>
        {!direct && trace.length > 0 && (
          <ol aria-label="Processing steps" aria-live="polite">
            {[
              "Read evidence",
              "Count inputs",
              "Apply rules",
              "Prepare report",
            ].map((name, i) => (
              <li className={trace[i] ? "ready" : ""} key={name}>
                <strong>
                  0{i + 1} · {name}
                </strong>
                <small>{trace[i] || "Waiting"}</small>
              </li>
            ))}
          </ol>
        )}
        {report?.source === "github" && !report.runs.length && (
          <div className="project-fallback">
            <strong>No workflow results on this branch.</strong>
            <p>
              If this repository is public, Penguin can check the current file
              list directly.
            </p>
            <button
              type="button"
              className="access-primary"
              onClick={openPublicProject}
            >
              Use public repository check
            </button>
          </div>
        )}
        {report && (
          <Review
            thinking={thinking}
            askAgents={askAgents}
            report={report}
            key={report.created}
          />
        )}
      </section>
    </>
  );
}
