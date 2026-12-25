import { useState } from "react";
import { post, request, useResource } from "../lib/api";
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
type Report = {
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
type Advice = { model: string; focus: keyof typeof actions };

export function GithubLogin() {
  const status = useResource<{ enabled: boolean }>(base + "status");
  return (
    <>
      {new URLSearchParams(location.search).has("github") && (
        <p role="alert">GitHub sign-in did not finish. Please try again.</p>
      )}
      {status.data?.enabled && (
        <p>
          <a className="button" href={base + "start"}>
            Continue with GitHub
          </a>
        </p>
      )}
    </>
  );
}

function folderChecks(paths: string[]): Check[] {
  const rules: [string, RegExp, string][] = [
    [
      "Project overview",
      /^readme(?:\..+)?$/i,
      "Add a root README with setup and verification steps.",
    ],
    [
      "Test files",
      /(^|\/)(__tests__|tests?|spec)\/|(^|\/)test_[^/]+\.py$|\.(test|spec)\.|Test\.java$/i,
      "Check the test layout or add a small regression test.",
    ],
    [
      "CI configuration",
      /^(\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.yml|Jenkinsfile|azure-pipelines\.yml)$/i,
      "Verify which automation runs before a merge.",
    ],
    [
      "Dependency metadata",
      /(^|\/)(package\.json|pyproject\.toml|requirements[^/]*\.txt|pom\.xml|go\.mod|Cargo\.toml|build\.gradle(\.kts)?|Gemfile|composer\.json|[^/]+\.csproj)$/i,
      "Document dependencies or explain why none are needed.",
    ],
  ];
  return rules.map(([name, pattern, missing]) => {
    const found = paths.filter((path) => pattern.test(path));
    return {
      name,
      status: found.length ? "passed" : "incomplete",
      detail: found.length ? found.length + " matching · " + found[0] : missing,
    };
  });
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
function Review({ report }: { report: Report }) {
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
    } catch {
      setError(
        "Qwen is unavailable. The checks and export are still available.",
      );
    } finally {
      setBusy(false);
    }
  }
  function download() {
    const data = {
      ...report,
      concern,
      summary: explanations[concern],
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
    <div className="ra-result">
      <h3>
        {report.name} · {report.revision}
      </h3>
      <p>{explanations[concern]}</p>
      {report.checks.map((r, i) => (
        <div className="ra-row" key={i}>
          <strong>{r.name}</strong>
          <span className={"ra-" + r.status}>{r.status}</span>
          <small>{r.detail}</small>
        </div>
      ))}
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
            <option key={d}>{d}</option>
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
      <p>
        Qwen selects a follow-up using only the overall result and your
        decision. Export before leaving to keep this review.
      </p>
      <div className="ra-actions">
        <button
          type="button"
          className="button"
          disabled={busy}
          onClick={suggest}
        >
          {busy ? "Asking Qwen…" : "Ask Qwen for a next step"}
        </button>
        <button type="button" className="button" onClick={download}>
          Export review JSON
        </button>
      </div>
      {advice && (
        <p role="status">
          <strong>{advice.model}</strong> · {actions[advice.focus]}
        </p>
      )}
      {error && <p role="alert">{error}</p>}
    </div>
  );
}

export function RepositoryAudit() {
  const [accountPage, setAccountPage] = useState(1);
  const accounts = useResource<{
    connected: boolean;
    accounts: { id: number; login: string }[];
    install: string;
    more: boolean;
  }>(base + "installations?page=" + accountPage);
  const [chosenInstallation, setInstallation] = useState(0);
  const singleAccount =
    accounts.data?.connected &&
    accounts.data.accounts.length === 1 &&
    accountPage === 1 &&
    !accounts.data.more;
  const installation =
    chosenInstallation || (singleAccount ? accounts.data!.accounts[0].id : 0);
  const [page, setPage] = useState(1);
  const [repo, setRepo] = useState(0);
  const [files, setFiles] = useState<string[]>([]);
  const [chosenSource, setSource] = useState("");
  const source =
    chosenSource ||
    (accounts.data?.connected || accounts.error ? "github" : "folder");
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
  async function audit() {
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
      const local = source === "folder";
      stage(
        local ? "Reading folder inventory" : "Fetching GitHub workflow results",
      );
      if (local) {
        name = files[0].split("/")[0];
        revision = "Local snapshot";
        paths = files
          .map((f) => f.slice(f.indexOf("/") + 1))
          .filter(
            (f) =>
              !/(^|\/)(\.git|node_modules|\.venv|dist|vendor|build|target)\//.test(
                f,
              ),
          );
        if (!paths.length) throw new Error("No project files");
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
      stage(
        local
          ? paths.length + " file paths in scope"
          : runs.length + " runs received",
      );
      const checks = local
        ? folderChecks([...new Set(paths)].sort())
        : workflowChecks(runs.filter((r) => r.head_sha === runs[0]?.head_sha));
      stage(checks.length + " checks · " + outcome(checks));
      stage("Ready for human review");
      setReport({
        name,
        revision,
        source,
        created: new Date().toISOString(),
        checks,
        trace: log,
        runs,
      });
    } catch (e) {
      setError(
        source === "folder"
          ? "Choose a project with files outside build and dependency folders."
          : contractError(e),
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="repo-audit" aria-label="Project audit">
      <div className="ra-header">
        <div>
          <small>PROJECT REVIEW</small>
          <h2>Start a project audit</h2>
        </div>
        <span>Read only</span>
      </div>
      <fieldset disabled={busy}>
        <label>
          Evidence source
          <select
            value={source}
            onChange={(e) => {
              reset();
              setSource(e.target.value);
            }}
          >
            <option value="folder">Local project folder</option>
            <option value="github">GitHub Actions</option>
          </select>
        </label>
        {source === "folder" ? (
          <>
            <p>
              Check file names for documentation, tests, CI and dependency
              manifests. Files stay in this browser. No project code is
              executed.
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
          </>
        ) : (
          <>
            <p>
              Review the latest run per workflow for the newest revision in up
              to 30 default-branch runs. This reads existing results.
            </p>
            {accounts.loading ? (
              <p>Loading accounts…</p>
            ) : accounts.error ? (
              <p role="alert">{contractError(accounts.error)}</p>
            ) : !accounts.data?.connected ? (
              <>
                <GithubLogin />
                <p>
                  Requires GitHub sign-in and an installed Penguin GitHub App.
                  If sign-in is unavailable, choose a local folder.
                </p>
              </>
            ) : (
              <>
                <p role="status">
                  {accounts.data.accounts.length
                    ? "GitHub connected. Choose a repository to review its existing workflow results."
                    : "GitHub sign-in succeeded. No installations are visible yet. Install Penguin on the account that owns the repository, then refresh access."}
                </p>
                <a
                  href={accounts.data.install}
                  target="_blank"
                  rel="noreferrer"
                >
                  {accounts.data.accounts.length
                    ? "Manage GitHub repository access ↗"
                    : "Install Penguin on GitHub ↗"}
                </a>
                <button
                  className="button"
                  onClick={() => {
                    reset();
                    setSource("github");
                    setInstallation(0);
                    setRepo(0);
                    setPage(1);
                    if (accountPage === 1) accounts.reload();
                    else setAccountPage(1);
                  }}
                >
                  Refresh access
                </button>
                {accounts.data.accounts.length > 0 && (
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
                      {accounts.data.accounts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.login}
                        </option>
                      ))}
                    </select>
                  </label>
                )}
                {(accounts.data.more || accountPage > 1) && (
                  <button
                    className="button"
                    onClick={() => {
                      reset();
                      setInstallation(0);
                      setRepo(0);
                      setPage(1);
                      setAccountPage(accounts.data?.more ? accountPage + 1 : 1);
                    }}
                  >
                    {accounts.data.more ? "Next accounts" : "First accounts"}
                  </button>
                )}
                {repos.error && (
                  <p role="alert">{contractError(repos.error)}</p>
                )}
                {repos.loading && <p>Loading repositories…</p>}
                {repos.data && (
                  <>
                    <p role="status">
                      {repos.data.repos.length === 0
                        ? "No repositories are visible here. Check repository access on GitHub and refresh."
                        : repos.data.repos.length + " accessible on this page"}
                    </p>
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
            )}
          </>
        )}
        <button
          className="button ra-primary"
          onClick={audit}
          disabled={
            source === "folder"
              ? !files.length
              : !repo || !repos.data?.repos.some((r) => r.id === repo)
          }
        >
          {busy ? "Reviewing…" : "Start audit"}
        </button>
      </fieldset>
      {error && <p role="alert">{error}</p>}
      <ol aria-live="polite">
        {["Collect", "Correlate", "Evaluate", "Report"].map((name, i) => (
          <li className={trace[i] ? "ready" : ""} key={name}>
            <strong>
              0{i + 1} · {name}
            </strong>
            <small>{trace[i] || "Waiting"}</small>
          </li>
        ))}
      </ol>
      {report && <Review report={report} key={report.created} />}
    </section>
  );
}
