import { useState } from "react";
import { Icon } from "../ui/icons";
import { request } from "../lib/api";
import { contractError } from "../lib/operationApi";

type History = {
  name: string;
  runs: number;
  latest: {
    id: number;
    name: string;
    head_branch: string | null;
    head_sha: string;
    status: string;
    conclusion: string | null;
  } | null;
  workflowCount: number;
  workflows: { name: string; file: string }[];
  more: boolean;
};

const starter = `name: Penguin project check
on: workflow_dispatch
permissions:
  contents: read
jobs:
  inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - name: Count tracked files
        run: |
          echo "Commit: $GITHUB_SHA"
          git ls-files -z | python3 -c "import sys; n=sys.stdin.buffer.read().count(bytes([0])); print('Tracked files:', n); sys.exit(int(n==0))"
`;

export function ActionsHistory({
  project,
  onRun,
  setBusy,
}: {
  project: string;
  onRun: () => void;
  setBusy: (value: boolean) => void;
}) {
  const [result, show] = useState<History>();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [file, select] = useState("");
  async function check() {
    const name = project.trim();
    if (
      !/^(?:https:\/\/github\.com\/)?[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,104}\/?$/i.test(
        name,
      )
    ) {
      setError("Enter a GitHub repository URL or owner/project.");
      return;
    }
    setBusy(true);
    setLoading(true);
    setError("");
    try {
      const next = await request<History>(
        "/api/operations/github.history?" +
          new URLSearchParams({ repository: name }),
      );
      show(next);
      select(next.workflows[0]?.file ?? "");
    } catch (err) {
      show(undefined);
      setError(contractError(err));
    } finally {
      setLoading(false);
      setBusy(false);
    }
  }
  const url = result && "https://github.com/" + result.name + "/actions";
  const latest = result?.latest;
  return (
    <>
      <button
        className="access-refresh"
        type="button"
        disabled={!project.trim() || loading}
        onClick={check}
      >
        <Icon name="activity" size={17} />
        {loading ? "Checking Actions…" : "Check Actions"}
      </button>
      {error && <p role="alert">{error}</p>}
      {result && (
        <section
          aria-label="GitHub Actions history"
          className="project-history"
        >
          <h3 role="status">
            {result.runs
              ? result.runs.toLocaleString() +
                " workflow run" +
                (result.runs === 1 ? "" : "s")
              : "No GitHub Actions runs yet"}
          </h3>
          {latest && (
            <p>
              <a
                target="_blank"
                rel="noopener noreferrer"
                href={url + "/runs/" + latest.id}
              >
                {latest.name} · {latest.conclusion || latest.status}{" "}
                <Icon name="external" size={14} />
              </a>
              <br />
              Latest run across all branches · {latest.head_branch} ·{" "}
              <code>{latest.head_sha.slice(0, 10)}</code>
            </p>
          )}
          {result.workflowCount === 0 ? (
            <>
              <p>
                No workflow is configured. Run Penguin’s own checks here without
                changing your repository.
              </p>
              <button
                type="button"
                className="access-primary"
                disabled={loading}
                onClick={onRun}
              >
                Run checks in Penguin
              </button>
            </>
          ) : file ? (
            <>
              <label>
                Workflow to open
                <select value={file} onChange={(e) => select(e.target.value)}>
                  {result.workflows.map((item) => (
                    <option key={item.file} value={item.file}>
                      {item.name} · {item.file}
                    </option>
                  ))}
                </select>
              </label>
              <a
                target="_blank"
                rel="noopener noreferrer"
                className="access-primary"
                href={url + "/workflows/" + encodeURIComponent(file)}
              >
                Run workflow on GitHub <Icon name="external" size={15} />
              </a>
              <p>
                On GitHub, choose a branch and confirm. If Run workflow is
                missing, check your write access and whether this workflow
                allows manual runs.
              </p>
            </>
          ) : (
            <p>No active workflow is available in this list.</p>
          )}
          {!result.workflows.some((w) => w.file === "penguin-project.yml") && (
            <details>
              <summary>Optional · Set up a manual workflow</summary>
              <p>
                Download this file, then add it to your default branch as{" "}
                <code>.github/workflows/penguin-project.yml</code>. It checks
                out the repository and counts tracked files on a GitHub runner.
              </p>
              <a
                download="penguin-project.yml"
                href={
                  "data:text/plain;charset=utf-8," + encodeURIComponent(starter)
                }
              >
                Download workflow file
              </a>
              <p>
                After committing, click Check Actions again, then open the
                workflow on GitHub.
              </p>

              <a
                href={url + "/new"}
                className="access-refresh"
                target="_blank"
                rel="noopener noreferrer"
              >
                Set up GitHub Actions <Icon name="external" size={14} />
              </a>
            </details>
          )}
          {result.workflowCount > 0 && (
            <a href={url} target="_blank" rel="noopener noreferrer">
              {result.more ? "See all workflows" : "View Actions history"} ↗
            </a>
          )}
        </section>
      )}
    </>
  );
}
