import { useMemo } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useAllRuns } from "../lib/api";
import { plural, shortSha } from "../lib/format";
import { repoPath, runPath } from "../lib/query";
import type { RunSummary } from "../lib/types";
import { useTitle } from "../Shell";
import { Empty, Load, Notice, Sha } from "../ui/kit";
import { Icon } from "../ui/icons";
import "./run.css";

/** Decorative gradient picked deterministically from the repository name. */
const GRADIENTS = [
  ["#7c6bff", "#3b8cff"],
  ["#ff6b9a", "#8b5cf6"],
  ["#18b8a7", "#3b8cff"],
  ["#f59e0b", "#ef4d5a"],
  ["#22c1ee", "#7c6bff"],
  ["#a855f7", "#ec4899"],
];
export function RepoAvatar({
  repo,
  size = 34,
}: {
  repo: string;
  size?: number;
}) {
  let h = 0;
  for (const ch of repo) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  const [a, b] = GRADIENTS[h % GRADIENTS.length];
  const name = repo.split("/").slice(1).join("/") || repo;
  return (
    <span
      className="repo-avatar"
      aria-hidden="true"
      style={{
        width: size,
        height: size,
        fontSize: Math.round(size * 0.42),
        borderRadius: Math.round(size * 0.3),
        background: `linear-gradient(135deg, ${a}, ${b})`,
        boxShadow: `0 8px 18px -8px ${a}`,
      }}
    >
      {name[0]?.toUpperCase() || "?"}
    </span>
  );
}

export function Scans() {
  useTitle("Scans");
  const runs = useAllRuns();
  const [params, setParams] = useSearchParams();
  const repo = params.get("repo") || "";
  const q = params.get("q") || "";
  const all = useMemo(() => runs.data?.runs || [], [runs.data]);
  const repos = useMemo(
    () => [...new Set(all.map((r) => r.repo))].sort(),
    [all],
  );
  const rows = all.filter(
    (r) =>
      (!repo || r.repo === repo) &&
      `${r.title} ${r.repo} ${r.commit} ${r.id}`
        .toLowerCase()
        .includes(q.toLowerCase()),
  );
  const set = (k: string, v: string) => {
    const n = new URLSearchParams(params);
    if (v) n.set(k, v);
    else n.delete(k);
    setParams(n, { replace: true });
  };
  const revisions = new Set(all.map((r) => r.commit)).size;
  const cases = all.reduce((n, r) => n + r.findings, 0);
  return (
    <div className="page scans-page">
      <header className="list-hero">
        <div>
          <span className="list-eyebrow">
            <Icon name="scan" size={14} /> Work
          </span>
          <h1>Scans</h1>
          <p className="lede">
            Published scan reports, newest first. Each scan is an immutable
            report bound to one exact revision.
          </p>
        </div>
        <dl className="list-stats" aria-label="Scan totals">
          <div>
            <dt>Scans</dt>
            <dd>{runs.data ? all.length : "–"}</dd>
          </div>
          <div>
            <dt>Repositories</dt>
            <dd>{runs.data ? repos.length : "–"}</dd>
          </div>
          <div>
            <dt>Revisions</dt>
            <dd>{runs.data ? revisions : "–"}</dd>
          </div>
          <div>
            <dt>Review cases</dt>
            <dd>{runs.data ? cases : "–"}</dd>
          </div>
        </dl>
      </header>
      <div className="toolbar list-toolbar">
        <label className="search">
          <Icon name="search" size={14} />
          <span className="sr-only">Filter scans</span>
          <input
            data-page-search
            type="search"
            placeholder="Title, revision or run ID"
            value={q}
            onChange={(e) => set("q", e.target.value)}
          />
        </label>
        <label className="inline-select">
          Repository
          <select value={repo} onChange={(e) => set("repo", e.target.value)}>
            <option value="">All repositories</option>
            {repos.map((r) => (
              <option key={r}>{r}</option>
            ))}
          </select>
        </label>
        {runs.data && (
          <span className="small muted">{plural(rows.length, "scan")}</span>
        )}
        <button type="button" className="toolbar-end" onClick={runs.reload}>
          Refresh
        </button>
      </div>
      <Load res={runs} context="scans" rows={8}>
        {(d) => (
          <>
            {d.truncated && (
              <Notice tone="warn" title="Showing the newest 1,000 scans">
                The service has more; refine by repository.
              </Notice>
            )}
            {rows.length ? (
              <RunTable runs={rows} />
            ) : (
              <Empty title="No scans match" />
            )}
            <p className="small muted list-foot">
              Coverage, partial scanners and job state are shown per scan. The
              list endpoint does not report them, so they are not summarized
              here.
            </p>
          </>
        )}
      </Load>
    </div>
  );
}

export function RunTable({
  runs,
  showRepo = true,
}: {
  runs: RunSummary[];
  showRepo?: boolean;
}) {
  const max = Math.max(1, ...runs.map((r) => r.findings));
  return (
    <div className="table-wrap run-table">
      <table className="grid">
        <thead>
          <tr>
            <th scope="col">Scan</th>
            {showRepo && <th scope="col">Repository</th>}
            <th scope="col">Revision</th>
            <th scope="col">Review cases</th>
            <th scope="col">Run ID</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((r) => (
            <tr key={r.id}>
              <td className="cell-title">
                <span className="scan-cell">
                  <span className="scan-icon" aria-hidden="true">
                    <Icon name="scan" size={15} />
                  </span>
                  <Link to={runPath(r.id)}>{r.title}</Link>
                </span>
              </td>
              {showRepo && (
                <td>
                  <Link to={repoPath(r.repo)} className="repo-link">
                    <RepoAvatar repo={r.repo} size={24} />
                    <span>{r.repo}</span>
                  </Link>
                </td>
              )}
              <td>
                <span className="rev-chip">
                  <Icon name="commit" size={12} />
                  <Sha value={r.commit} n={10} />
                </span>
              </td>
              <td title="Grouped review cases in the report (the API field is named findings)">
                <span className="case-meter">
                  <span className="case-bar" aria-hidden="true">
                    <span style={{ width: `${(100 * r.findings) / max}%` }} />
                  </span>
                  <b>{r.findings}</b>
                </span>
              </td>
              <td className="mono small muted" title={r.id}>
                {shortSha(r.id, 12)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
