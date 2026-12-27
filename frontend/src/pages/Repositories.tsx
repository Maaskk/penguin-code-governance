import { RepositoryAudit } from "./RepositoryAudit";
import { useMemo, useState, type FormEvent } from "react";
import {
  Link,
  useNavigate,
  useParams,
  useSearchParams,
} from "react-router-dom";
import { useAllRuns, useResource } from "../lib/api";
import { contractError, runContract, useContract } from "../lib/operationApi";
import { plural, shortSha } from "../lib/format";
import { enc, groupByRepo, repoPath, runPath } from "../lib/query";
import type { Paged, PullRequestReview, RunSummary } from "../lib/types";
import { useTitle } from "../Shell";
import { Empty, Load, Notice, Section, Sha } from "../ui/kit";
import { Icon } from "../ui/icons";
import { PrTable } from "./PullRequests";
import { RepoAvatar, RunTable } from "./Scans";
import "./run.css";

/** Review cases per published scan, oldest to newest (real counts only). */
function CaseSpark({ runs }: { runs: RunSummary[] }) {
  const series = [...runs].reverse().slice(-12);
  const max = Math.max(1, ...series.map((r) => r.findings));
  const w = 120,
    h = 34,
    step = series.length > 1 ? w / (series.length - 1) : 0;
  const pts = series.map(
    (r, i) => [i * step, h - 3 - (r.findings / max) * (h - 8)] as const,
  );
  const line = pts.map(([x, y], i) => `${i ? "L" : "M"}${x},${y}`).join(" ");
  return (
    <svg
      className="spark"
      viewBox={`-3 0 ${w + 6} ${h}`}
      role="img"
      aria-label={`Review cases per scan: ${series.map((r) => r.findings).join(", ")}`}
    >
      {series.length > 1 && (
        <path d={`${line} L${w},${h} L0,${h} Z`} className="spark-area" />
      )}
      {series.length > 1 && <path d={line} className="spark-line" />}
      {pts.map(([x, y], i) => (
        <circle
          key={i}
          cx={series.length > 1 ? x : w / 2}
          cy={y}
          r={i === pts.length - 1 ? 3.5 : 2}
          className="spark-dot"
        />
      ))}
    </svg>
  );
}

function CheckDependencies() {
  const navigate = useNavigate();
  const [file, setFile] = useState<File>();
  const [repo, setRepo] = useState("");
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !file || !consent) return;
    setError("");
    if (file.size > 512 * 1024) {
      setError("Use an npm lockfile smaller than 512 KiB.");
      return;
    }
    setBusy(true);
    try {
      const result = await runContract<{ run: string }>("personal.audit", {
        repository: repo,
        lockfile: await file.text(),
        consent,
      });
      navigate(runPath(result.run));
    } catch (problem) {
      setError(contractError(problem));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Section title="Check npm dependencies">
      <p>
        Upload your repository’s package-lock.json. Penguin saves the matched
        advisories in this workspace.
      </p>
      <form className="stack personal-audit-form" onSubmit={submit}>
        <label>
          <span>Repository name</span>
          <input
            required
            value={repo}
            onChange={(event) => setRepo(event.target.value)}
            maxLength={63}
            pattern={String.raw`[A-Za-z0-9][A-Za-z0-9._\-]{0,62}`}
            placeholder="my-app"
          />
        </label>
        <label>
          <span>npm lockfile</span>
          <input
            type="file"
            accept=".json,application/json"
            required
            onChange={(event) => setFile(event.target.files?.[0])}
          />
        </label>
        <label className="personal-audit-consent">
          <input
            type="checkbox"
            checked={consent}
            onChange={(event) => setConsent(event.target.checked)}
            required
          />
          Send dependency package names and versions to OSV.dev for an advisory
          lookup.
        </label>
        <button
          type="submit"
          className="primary"
          disabled={busy || !repo || !file || !consent}
        >
          {busy ? "Checking dependencies…" : "Run dependency check"}
        </button>
        {error && (
          <p role="alert" className="field-error">
            {error}
          </p>
        )}
      </form>
    </Section>
  );
}

export function Repositories() {
  useTitle("Repositories");
  const personal = useContract<{ enabled: boolean }>("personal.audit");
  const runs = useAllRuns();
  const [params, setParams] = useSearchParams();
  const q = params.get("q") || "";
  const groups = useMemo(() => groupByRepo(runs.data?.runs || []), [runs.data]);
  const shown = groups.filter((g) =>
    g.repo.toLowerCase().includes(q.toLowerCase()),
  );
  const owners = [...new Set(shown.map((g) => g.repo.split("/")[0]))];
  return (
    <div className="page repos-page">
      <header className="repo-intro">
        <div>
          <span className="polar-kicker">
            <Icon name="repo" size={15} /> Project review
          </span>
          <h1>Repositories</h1>
          <p>
            Start here for your own code. Already have results from two analysis
            tools? Compare them with AI.
          </p>
        </div>
        <Link className="report-link" to="/agents?audit=1">
          <Icon name="agent" size={17} />
          Try Live Java
        </Link>
        <Link className="report-link" to="/agents?audit=1&mode=import">
          <Icon name="layers" size={17} />
          Compare my reports
        </Link>
      </header>
      <RepositoryAudit
        dependencies={
          personal.data?.enabled ? <CheckDependencies /> : undefined
        }
      />
      <section className="saved-repos" aria-label="Saved repository reports">
        <h2>Saved reports</h2>
        {(!runs.data || groups.length > 0 || q) && (
          <>
            <div className="toolbar list-toolbar">
              <label className="search">
                <Icon name="search" size={14} />
                <span className="sr-only">Find a repository</span>
                <input
                  data-page-search
                  type="search"
                  placeholder="Find a repository"
                  value={q}
                  onChange={(e) =>
                    setParams(e.target.value ? { q: e.target.value } : {}, {
                      replace: true,
                    })
                  }
                />
              </label>
              {runs.data && (
                <span className="small muted">
                  {plural(shown.length, "repository", "repositories")}
                </span>
              )}
            </div>
          </>
        )}
        <Load res={runs} context="repositories" rows={6}>
          {(d) => (
            <>
              {d.truncated && (
                <Notice tone="warn" title="Showing the newest 1,000 scans only">
                  Older scans exist; repository counts below are lower bounds.
                </Notice>
              )}
              {shown.length ? (
                owners.map((owner) => (
                  <section
                    key={owner}
                    className="owner-group"
                    aria-label={owner}
                  >
                    <h2 className="owner-title">
                      <Icon name="user" size={14} />
                      {owner}
                    </h2>
                    <div className="repo-grid">
                      {shown
                        .filter((g) => g.repo.split("/")[0] === owner)
                        .map((g) => (
                          <Link
                            key={g.repo}
                            to={repoPath(g.repo)}
                            className="repo-tile"
                          >
                            <span className="rt-head">
                              <RepoAvatar repo={g.repo} size={40} />
                              <span className="rt-name">
                                <strong>
                                  {g.repo.split("/").slice(1).join("/")}
                                </strong>
                                <small>{owner}</small>
                              </span>
                              <Icon name="chevron" size={14} />
                            </span>
                            <span className="rt-stats">
                              <span>
                                <b>{g.runs.length}</b>{" "}
                                {g.runs.length === 1 ? "scan" : "scans"}
                              </span>
                              <span>
                                <b>{g.revisions}</b>{" "}
                                {g.revisions === 1 ? "revision" : "revisions"}
                              </span>
                              <span>
                                <b>{g.runs[0].findings}</b> latest cases
                              </span>
                            </span>
                            <span className="rt-spark">
                              <CaseSpark runs={g.runs} />
                            </span>
                            <span className="rt-latest">
                              <span className="rev-chip">
                                <Icon name="commit" size={12} />
                                {shortSha(g.runs[0].commit, 10)}
                              </span>
                              <span className="rt-title">
                                {g.runs[0].title}
                              </span>
                            </span>
                          </Link>
                        ))}
                    </div>
                  </section>
                ))
              ) : (
                <Empty
                  title={q ? "No repository matches" : "No saved reports yet"}
                >
                  {q
                    ? "Try a shorter name."
                    : "Published scans appear here. Export project reviews as JSON to keep your own copy."}
                </Empty>
              )}
            </>
          )}
        </Load>
      </section>
    </div>
  );
}

export function RepositoryDetail() {
  const { owner = "", name = "" } = useParams();
  const repo = `${owner}/${name}`;
  useTitle(repo);
  const runs = useAllRuns();
  const prs = useResource<Paged<PullRequestReview>>(
    `/api/workspace/pr-reviews/list?repo=${enc(repo)}&limit=25`,
  );
  const mine = (runs.data?.runs || []).filter((r) => r.repo === repo);
  const revisions = [...new Set(mine.map((r) => r.commit))];
  return (
    <div className="page repo-detail">
      <header className="run-hero">
        <div className="run-hero-main">
          <RepoAvatar repo={repo} size={56} />
          <div className="run-hero-text">
            <nav className="run-crumbs" aria-label="Breadcrumb">
              <Link to="/repositories">Repositories</Link>
              <Icon name="chevron" size={12} />
              <span>{owner}</span>
            </nav>
            <h1>{name}</h1>
            <p className="run-sub">
              Scan and pull-request history for <strong>{repo}</strong>, limited
              to records your account can read.
            </p>
          </div>
        </div>
        <div className="run-hero-side">
          {mine[0] && (
            <Link className="button primary" to={runPath(mine[0].id)}>
              Open latest scan
            </Link>
          )}
          {runs.data && mine.length > 0 && (
            <dl className="hero-mini-stats">
              <div>
                <dt>Scans</dt>
                <dd>{mine.length}</dd>
              </div>
              <div>
                <dt>Revisions</dt>
                <dd>{revisions.length}</dd>
              </div>
              <div>
                <dt>Latest cases</dt>
                <dd>{mine[0].findings}</dd>
              </div>
            </dl>
          )}
        </div>
      </header>
      <Load res={runs} context="this repository" rows={4}>
        {() =>
          mine.length ? (
            <section className="ov-card run-section" aria-labelledby="hist-h">
              <header className="ov-head">
                <h2 id="hist-h">Scan history</h2>
                <span className="small muted">
                  {plural(mine.length, "scan")} across{" "}
                  {plural(revisions.length, "revision")}
                </span>
              </header>
              <div className="detail-spark">
                <CaseSpark runs={mine} />
                <span className="small muted">
                  Review cases per scan, oldest to newest · latest{" "}
                  <Sha value={mine[0].commit} n={10} />
                </span>
              </div>
              <RunTable runs={mine} showRepo={false} />
            </section>
          ) : (
            <Notice title="No authorized scans for this repository">
              It does not exist, has no published scan, or is outside your
              scope.
            </Notice>
          )
        }
      </Load>
      <section className="ov-card run-section" aria-labelledby="pr-h">
        <header className="ov-head">
          <h2 id="pr-h">Pull request reviews</h2>
          <span className="small muted">Historical local admissions</span>
        </header>
        <Load res={prs} context="pull request reviews" rows={2}>
          {(p) =>
            p.items.length ? (
              <PrTable items={p.items} />
            ) : (
              <Empty title="No pull request admissions recorded for this repository" />
            )
          }
        </Load>
      </section>
    </div>
  );
}
