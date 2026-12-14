import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  ApiError,
  loadWorkspace,
  request,
  useAllRuns,
  useIdentity,
  useResource,
} from "../lib/api";
import {
  humanize,
  levelRank,
  parseTime,
  relativeTime,
  shortSha,
} from "../lib/format";
import { enc, jobPath, repoPath, roomPath, runPath } from "../lib/query";
import type {
  ActivityEvent,
  AuditJob,
  InboxPage,
  InboxRow,
  RunSummary,
  Workspace,
} from "../lib/types";
import { useTitle } from "../Shell";
import { Icon, LevelGlyph, type IconName } from "../ui/icons";
import { Empty, Loading, Problem } from "../ui/kit";
import { eventSummary } from "./Activity";
import { STAGES } from "./Job";

const LIFECYCLE = [
  ["open", "Open"],
  ["investigating", "Investigating"],
  ["awaiting_evidence", "Awaiting evidence"],
  ["reviewed", "Reviewed"],
] as const;
const SEVERITIES = ["error", "warning", "note", "unknown"] as const;
type Sev = (typeof SEVERITIES)[number];
const sevOf = (r: InboxRow): Sev => {
  const v = r.priority || r.proposed_severity || "unknown";
  return (SEVERITIES as readonly string[]).includes(v) ? (v as Sev) : "unknown";
};

/** Every inbox row in scope, paged against one frozen snapshot (bounded). */
function useInboxSnapshot() {
  const [state, set] = useState<{
    items?: InboxRow[];
    total?: number;
    truncated?: boolean;
    error?: ApiError;
  }>({});
  useEffect(() => {
    let live = true;
    (async () => {
      const items: InboxRow[] = [];
      let snap = "";
      for (let page = 0; page < 10; page++) {
        const p = await request<InboxPage>(
          `/api/workspace/inbox/all?limit=100&offset=${page * 100}${snap}`,
        );
        snap = `&through_event=${p.snapshot.through_event}&through_report=${p.snapshot.through_report}`;
        items.push(...p.items);
        if (items.length >= p.total)
          return { items, total: p.total, truncated: false };
      }
      return { items, total: items.length, truncated: true };
    })().then(
      (r) => live && set(r),
      (e) =>
        live &&
        set({ error: e instanceof ApiError ? e : new ApiError(0, String(e)) }),
    );
    return () => {
      live = false;
    };
  }, []);
  return state;
}

export function Home() {
  useTitle("Overview");
  const me = useIdentity();
  const inbox = useInboxSnapshot();
  const runs = useAllRuns();
  const activity = useResource<ActivityEvent[]>(
    "/api/workspace/activity/all?limit=100",
  );
  const items = inbox.items;

  const stats = useMemo(() => {
    if (!items) return;
    const life = Object.fromEntries(LIFECYCLE.map(([k]) => [k, 0])) as Record<
      string,
      number
    >;
    for (const r of items) life[r.status] = (life[r.status] || 0) + 1;
    const pending = items.filter((r) => r.status !== "reviewed");
    const sev = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<
      Sev,
      number
    >;
    for (const r of pending) sev[sevOf(r)]++;
    const mine = me.value
      ? items.filter((r) => r.owner === me.value!.user)
      : [];
    return { life, pending, sev, mine };
  }, [items, me.value]);

  if (inbox.error)
    return (
      <div className="page">
        <Problem error={inbox.error} context="the overview" />
      </div>
    );

  return (
    <div className="page overview">
      <Hero
        user={me.value?.user}
        reviewer={me.value?.canReview}
        total={items?.length}
        life={stats?.life}
        pending={stats?.pending.length}
        mine={stats?.mine.filter((r) => r.status !== "reviewed").length}
      />
      <section className="home-guide" aria-labelledby="home-guide-title">
        <div className="home-guide-intro">
          <span className="home-guide-kicker">
            A clear path through each review
          </span>
          <h2 id="home-guide-title">From approved scope to evidence</h2>
          <p>
            Every audit stays tied to an approved revision pair. Nothing runs
            until a reviewer checks eligibility and confirms consent.
          </p>
          <Link className="button primary" to="/audits/new">
            <Icon name="scan" size={14} /> Start a new audit
          </Link>
        </div>
        <ol className="home-guide-steps">
          <li>
            <span>1</span>
            <div>
              <strong>Select scope</strong>
              <small>Choose an approved base and head</small>
            </div>
          </li>
          <li>
            <span>2</span>
            <div>
              <strong>Check eligibility</strong>
              <small>Check the selected scanner and worker</small>
            </div>
          </li>
          <li>
            <span>3</span>
            <div>
              <strong>Confirm and run</strong>
              <small>Review consent, then queue the audit</small>
            </div>
          </li>
          <li>
            <span>4</span>
            <div>
              <strong>Inspect evidence</strong>
              <small>Read scanner receipts and four stages</small>
            </div>
          </li>
        </ol>
      </section>
      <div className="kpis">
        <Kpi
          icon="alert"
          tone="error"
          label="Error priority, undecided"
          value={stats?.sev.error}
          hint="Scanner-assigned priority"
          to="/inbox"
        />
        <Kpi
          icon="user"
          tone="violet"
          label="Assigned to you"
          value={stats?.mine.filter((r) => r.status !== "reviewed").length}
          hint={`${stats?.mine.length ?? 0} including reviewed`}
          to="/inbox?owner=me"
        />
        <Kpi
          icon="clock"
          tone="amber"
          label="Blocked on evidence"
          value={stats?.life.awaiting_evidence}
          hint="Waiting for a response"
          to="/inbox?status=awaiting_evidence"
        />
        <ProgressKpi reviewed={stats?.life.reviewed} total={items?.length} />
      </div>

      <div className="ov-grid">
        <section className="ov-card ov-span-7" aria-labelledby="repos-h">
          <header className="ov-head">
            <h2 id="repos-h">Repositories by undecided findings</h2>
            <Link to="/repositories">All repositories</Link>
          </header>
          {stats ? (
            <>
              <RepoBoard pending={stats.pending} />
              <SeverityMix pending={stats.pending} />
            </>
          ) : (
            <Loading rows={4} />
          )}
        </section>
        <section className="ov-card ov-span-5" aria-labelledby="attn-h">
          <header className="ov-head">
            <h2 id="attn-h">Needs attention</h2>
            <Link to="/inbox?status=open">Open inbox</Link>
          </header>
          {stats ? <Attention pending={stats.pending} /> : <Loading rows={4} />}
        </section>

        <section className="ov-card ov-span-7" aria-labelledby="act-h">
          <header className="ov-head">
            <h2 id="act-h">Human review activity</h2>
            <Link to="/activity">All activity</Link>
          </header>
          {activity.data ? (
            <ActivityPanel events={activity.data} />
          ) : activity.error ? (
            <Problem error={activity.error} context="activity" />
          ) : (
            <Loading rows={5} />
          )}
        </section>
        <section className="ov-card ov-span-5" aria-labelledby="pipe-h">
          <header className="ov-head">
            <h2 id="pipe-h">Agent pipeline</h2>
            <Link to="/agents">Agent Studio</Link>
          </header>
          {runs.data ? (
            <Pipeline runs={runs.data.runs} />
          ) : (
            <Loading rows={4} />
          )}
        </section>

        <section className="ov-card ov-span-12" aria-labelledby="scans-h">
          <header className="ov-head">
            <h2 id="scans-h">Latest scans and scanner coverage</h2>
            <Link to="/scans">All scans</Link>
          </header>
          {runs.data ? (
            <ScanStrip runs={runs.data.runs.slice(0, 4)} />
          ) : (
            <Loading rows={3} />
          )}
        </section>
      </div>
      {inbox.truncated && (
        <p className="small muted">
          Overview computed from the newest 1,000 investigations.
        </p>
      )}
    </div>
  );
}

function Hero({
  user,
  reviewer,
  total,
  life,
  pending,
  mine,
}: {
  user?: string;
  reviewer?: boolean;
  total?: number;
  life?: Record<string, number>;
  pending?: number;
  mine?: number;
}) {
  const ready = total !== undefined && life;
  return (
    <section className="hero" aria-labelledby="hero-h">
      <div className="hero-copy">
        <span className="hero-eyebrow">
          <span className="pulse" aria-hidden="true" /> Security review
          workspace · authorized repositories
        </span>
        <h1 id="hero-h">
          {!ready ? (
            "Loading your workspace…"
          ) : pending ? (
            <>
              <span className="hero-number">{pending}</span> findings are ready
              for human review
            </>
          ) : total ? (
            "All current investigations have a human decision"
          ) : (
            "Welcome to your review workspace"
          )}
        </h1>
        {ready && (
          <p className="hero-sub">
            {life.reviewed} of {total} investigations decided ·{" "}
            {life.awaiting_evidence} blocked on evidence · {life.investigating}{" "}
            in progress
            {user && (
              <>
                {" "}
                · signed in as <strong>{user}</strong> (
                {reviewer ? "reviewer" : "viewer"})
              </>
            )}
          </p>
        )}
        <div className="hero-actions">
          <Link className="hero-btn primary" to="/audits/new">
            <Icon name="scan" size={14} /> Start a new audit
          </Link>
          <Link className="hero-btn" to="/inbox?status=open">
            Review open findings <Icon name="chevron" size={14} />
          </Link>
          {mine ? (
            <Link className="hero-btn" to="/inbox?owner=me">
              {mine} assigned to you
            </Link>
          ) : null}
        </div>
      </div>
      <div className="hero-chart">
        <Donut life={life} total={total} />
        <ul className="hero-legend">
          {LIFECYCLE.map(([k, label]) => (
            <li key={k} className={"lg-" + k}>
              <span className="swatch" aria-hidden="true" />
              <span className="lg-label">{label}</span>
              <span className="lg-n">{life ? life[k] : "–"}</span>
              <span className="lg-pct">
                {life && total ? Math.round((100 * life[k]) / total) + "%" : ""}
              </span>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

function Donut({
  life,
  total,
}: {
  life?: Record<string, number>;
  total?: number;
}) {
  const r = 64,
    c = 2 * Math.PI * r;
  let offset = 0;
  const gap = total && total > 1 ? 3 : 0;
  return (
    <svg
      className="donut"
      viewBox="0 0 168 168"
      role="img"
      aria-label={
        life && total
          ? LIFECYCLE.map(([k, l]) => `${l} ${life[k]}`).join(", ") +
            ` of ${total}`
          : "Lifecycle distribution loading"
      }
    >
      <circle cx="84" cy="84" r={r} className="donut-track" />
      {life && total
        ? LIFECYCLE.map(([k]) => {
            const len = (life[k] / total) * c;
            if (!len) return null;
            const seg = (
              <circle
                key={k}
                cx="84"
                cy="84"
                r={r}
                className={"donut-seg seg-" + k}
                strokeDasharray={`${Math.max(0.5, len - gap)} ${c}`}
                strokeDashoffset={-offset}
              />
            );
            offset += len;
            return seg;
          })
        : null}
      <text x="84" y="82" className="donut-total">
        {total ?? "–"}
      </text>
      <text x="84" y="103" className="donut-caption">
        investigations
      </text>
    </svg>
  );
}

function Kpi({
  icon,
  tone,
  label,
  value,
  hint,
  to,
}: {
  icon: IconName;
  tone: string;
  label: string;
  value?: number;
  hint: string;
  to: string;
}) {
  return (
    <Link to={to} className={"kpi kpi-" + tone}>
      <span className="kpi-icon" aria-hidden="true">
        <Icon name={icon} size={18} />
      </span>
      <span className="kpi-body">
        <span className="kpi-value">{value ?? "–"}</span>
        <span className="kpi-label">{label}</span>
        <span className="kpi-hint">{hint}</span>
      </span>
      <span className="kpi-go" aria-hidden="true">
        <Icon name="chevron" size={14} />
      </span>
    </Link>
  );
}

function ProgressKpi({
  reviewed,
  total,
}: {
  reviewed?: number;
  total?: number;
}) {
  const pct =
    reviewed !== undefined && total
      ? Math.round((100 * reviewed) / total)
      : undefined;
  const r = 22,
    c = 2 * Math.PI * r;
  return (
    <Link to="/inbox?status=reviewed" className="kpi kpi-teal">
      <svg className="kpi-ring" viewBox="0 0 56 56" aria-hidden="true">
        <circle cx="28" cy="28" r={r} className="ring-track" />
        <circle
          cx="28"
          cy="28"
          r={r}
          className="ring-fill"
          strokeDasharray={`${((pct ?? 0) / 100) * c} ${c}`}
        />
      </svg>
      <span className="kpi-body">
        <span className="kpi-value">{pct === undefined ? "–" : pct + "%"}</span>
        <span className="kpi-label">Review progress</span>
        <span className="kpi-hint">
          {reviewed ?? "–"} of {total ?? "–"} decided by a human
        </span>
      </span>
      <span className="kpi-go" aria-hidden="true">
        <Icon name="chevron" size={14} />
      </span>
    </Link>
  );
}

function SevSquares({ counts }: { counts: Record<Sev, number> }) {
  return (
    <span className="sev-squares">
      {(["error", "warning", "note"] as const).map((s) => (
        <span
          key={s}
          className={"sq sq-" + s + (counts[s] ? "" : " sq-zero")}
          title={`${counts[s]} ${s}`}
        >
          <b>{s[0].toUpperCase()}</b>
          {counts[s]}
          <span className="sr-only"> {s}</span>
        </span>
      ))}
    </span>
  );
}

function RepoBoard({ pending }: { pending: InboxRow[] }) {
  const repos = useMemo(() => {
    const map = new Map<string, Record<Sev, number> & { n: number }>();
    for (const r of pending) {
      const m = map.get(r.repo) || {
        error: 0,
        warning: 0,
        note: 0,
        unknown: 0,
        n: 0,
      };
      m[sevOf(r)]++;
      m.n++;
      map.set(r.repo, m);
    }
    return [...map].sort((a, b) => b[1].error - a[1].error || b[1].n - a[1].n);
  }, [pending]);
  if (!repos.length) return <Empty title="Nothing undecided" icon="check" />;
  const max = Math.max(...repos.map(([, m]) => m.n));
  return (
    <ul className="repo-board">
      {repos.slice(0, 6).map(([repo, m]) => (
        <li key={repo}>
          <Link to={repoPath(repo)} className="rb-name">
            <span className="rb-avatar" aria-hidden="true">
              {repo.split("/")[1]?.[0]?.toUpperCase() || "?"}
            </span>
            <span className="rb-text">
              <strong>{repo.split("/").slice(1).join("/")}</strong>
              <small>{repo.split("/")[0]}</small>
            </span>
          </Link>
          <SevSquares counts={m} />
          <span className="rb-bar" aria-hidden="true">
            {(["error", "warning", "note", "unknown"] as const).map((s) =>
              m[s] ? (
                <span
                  key={s}
                  className={"rb-" + s}
                  style={{ width: `${(100 * m[s]) / max}%` }}
                />
              ) : null,
            )}
          </span>
          <span className="rb-n">{m.n}</span>
        </li>
      ))}
    </ul>
  );
}

function Attention({ pending }: { pending: InboxRow[] }) {
  // Identical scanner messages are grouped so the queue shows distinct problems.
  const groups = new Map<string, { row: InboxRow; n: number; open: number }>();
  for (const r of pending) {
    const k = sevOf(r) + "|" + r.repo + "|" + r.title;
    const g = groups.get(k) || { row: r, n: 0, open: 0 };
    g.n++;
    if (r.status === "open") g.open++;
    groups.set(k, g);
  }
  const top = [...groups.values()]
    .sort(
      (a, b) => levelRank(sevOf(a.row)) - levelRank(sevOf(b.row)) || b.n - a.n,
    )
    .slice(0, 5);
  if (!top.length)
    return <Empty title="Nothing needs attention" icon="check" />;
  return (
    <ol className="attention">
      {top.map(({ row: r, n, open }) => (
        <li key={r.run + r.id} className={"att-" + sevOf(r)}>
          <span className={"att-glyph lv-" + sevOf(r)} aria-hidden="true">
            <LevelGlyph level={sevOf(r)} />
          </span>
          <Link
            to={n > 1 ? `/inbox?q=${enc(r.title)}` : roomPath(r.run, r.id)}
            className="att-body"
          >
            <span className="att-title">{r.title}</span>
            <span className="att-meta">
              {humanize(sevOf(r))} · {r.repo} ·{" "}
              {n > 1 ? `${open} open of ${n}` : humanize(r.status)}
            </span>
          </Link>
          {n > 1 && <span className="att-count">×{n}</span>}
        </li>
      ))}
    </ol>
  );
}

function SeverityMix({ pending }: { pending: InboxRow[] }) {
  const counts = { error: 0, warning: 0, note: 0, unknown: 0 };
  for (const r of pending) counts[sevOf(r)]++;
  const total = pending.length || 1;
  return (
    <div className="sev-mix">
      <div className="sev-mix-head">
        <span>Undecided by scanner priority</span>
        <strong>{pending.length}</strong>
      </div>
      <div className="sev-mix-bar" aria-hidden="true">
        {(["error", "warning", "note", "unknown"] as const).map((s) =>
          counts[s] ? (
            <span
              key={s}
              className={"rb-" + s}
              style={{ width: `${(100 * counts[s]) / total}%` }}
            />
          ) : null,
        )}
      </div>
      <ul className="sev-mix-legend">
        {(["error", "warning", "note"] as const).map((s) => (
          <li key={s}>
            <i className={"rb-" + s} aria-hidden="true" />
            {humanize(s)}
            <b>{counts[s]}</b>
            <span>{Math.round((100 * counts[s]) / total)}%</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function ActivityPanel({ events }: { events: ActivityEvent[] }) {
  const days = 14;
  const today = new Date();
  today.setUTCHours(0, 0, 0, 0);
  const start = today.getTime() - (days - 1) * 86400000;
  const buckets = Array.from({ length: days }, (_, i) => ({
    d: new Date(start + i * 86400000),
    n: 0,
    decisions: 0,
  }));
  for (const e of events) {
    const t = parseTime(e.value.recorded_at);
    if (!t) continue;
    const i = Math.floor((t.getTime() - start) / 86400000);
    if (i >= 0 && i < days) {
      buckets[i].n++;
      if (e.kind === "decision") buckets[i].decisions++;
    }
  }
  const max = Math.max(1, ...buckets.map((b) => b.n));
  const total = buckets.reduce((n, b) => n + b.n, 0);
  return (
    <div className="activity-panel">
      <div className="act-chart">
        <div className="act-summary">
          <strong>{total}</strong>
          <span>review events in the last {days} days</span>
          <span className="act-key">
            <i className="k-all" /> all events <i className="k-dec" /> decisions
          </span>
        </div>
        <svg
          viewBox={`0 0 ${days * 20} 90`}
          preserveAspectRatio="none"
          role="img"
          aria-label={`${total} review events in the last ${days} days`}
        >
          {buckets.map((b, i) => {
            const h = (b.n / max) * 78;
            const hd = (b.decisions / max) * 78;
            return (
              <g key={i}>
                <title>{`${b.d.toISOString().slice(0, 10)}: ${b.n} events, ${b.decisions} decisions`}</title>
                <rect
                  x={i * 20 + 3}
                  y={8}
                  width="14"
                  height="78"
                  className="bar-bg"
                  rx="3"
                />
                {b.n > 0 && (
                  <rect
                    x={i * 20 + 3}
                    y={86 - h}
                    width="14"
                    height={h}
                    className="bar-all"
                    rx="3"
                  />
                )}
                {b.decisions > 0 && (
                  <rect
                    x={i * 20 + 3}
                    y={86 - hd}
                    width="14"
                    height={hd}
                    className="bar-dec"
                    rx="3"
                  />
                )}
              </g>
            );
          })}
        </svg>
        <div className="act-axis">
          <span>{buckets[0].d.toISOString().slice(5, 10)}</span>
          <span>today</span>
        </div>
      </div>
      <ol className="act-feed">
        {events.slice(0, 5).map((e) => (
          <li key={e.seq}>
            <span className={"act-dot kind-" + e.kind} aria-hidden="true" />
            <Link to={roomPath(e.run, e.case_id)}>{eventSummary(e)}</Link>
            <span className="act-who">
              {e.value.reviewer || "unknown"} ·{" "}
              {relativeTime(e.value.recorded_at)}
            </span>
          </li>
        ))}
        {!events.length && <li className="muted">No review events yet.</li>}
      </ol>
    </div>
  );
}

function Pipeline({ runs }: { runs: RunSummary[] }) {
  const [found, set] = useState<
    { run: RunSummary; job: AuditJob } | null | undefined
  >();
  useEffect(() => {
    let live = true;
    (async () => {
      for (const run of runs.slice(0, 6)) {
        try {
          const jobs = await request<AuditJob[]>(
            `/api/workspace/${enc(run.id)}/audit-jobs`,
          );
          const job = jobs.find((j) => j.cursor > 0) || jobs[0];
          if (job) return { run, job };
        } catch {
          /* restricted or unavailable: try the next scan */
        }
      }
      return null;
    })().then((r) => live && set(r));
    return () => {
      live = false;
    };
  }, [runs]);
  if (found === undefined) return <Loading rows={3} />;
  if (!found)
    return (
      <Empty title="No audit job recorded yet">
        Start one from a scan’s Audit jobs tab.
      </Empty>
    );
  const { run, job } = found;
  return (
    <div className="pipeline">
      <p className="pipe-meta">
        <span className={"pill pill-" + job.status}>
          {humanize(job.status)}
        </span>
        <span>
          {run.repo} · <span className="mono">{shortSha(run.commit)}</span>
        </span>
      </p>
      <ol className="pipe">
        {STAGES.map((s, i) => {
          const done = i < job.cursor;
          return (
            <li key={s.key} className={done ? "done" : "todo"}>
              <span className="pipe-node" aria-hidden="true">
                {done ? <Icon name="check" size={14} /> : s.role}
              </span>
              <span className="pipe-name">
                <span className="pipe-role">{s.role}</span> {s.name}
              </span>
              <span className="pipe-agent">{s.agent}</span>
              <span className="sr-only">
                {done ? "checkpoint recorded" : "no checkpoint"}
              </span>
            </li>
          );
        })}
      </ol>
      <p className="pipe-foot">
        {job.cursor} of 4 stage checkpoints recorded · {humanize(job.inference)}{" "}
        inference · <Link to={jobPath(run.id, job.id)}>Open trace</Link>
      </p>
    </div>
  );
}

function ScanStrip({ runs }: { runs: RunSummary[] }) {
  if (!runs.length) return <Empty title="No scans published yet" />;
  return (
    <div className="scan-strip">
      {runs.map((r) => (
        <ScanCard key={r.id} run={r} />
      ))}
    </div>
  );
}

function ScanCard({ run }: { run: RunSummary }) {
  const [ws, set] = useState<Workspace | null>();
  useEffect(() => {
    let live = true;
    loadWorkspace(run.id).then(
      (w) => live && set(w),
      () => live && set(null),
    );
    return () => {
      live = false;
    };
  }, [run.id]);
  const tools = ws ? Object.entries(ws.tools) : [];
  const decided = ws?.investigations.filter((i) => i.decision).length ?? 0;
  const n = ws?.investigations.length ?? run.findings;
  return (
    <Link to={runPath(run.id)} className="scan-card">
      <span className="sc-repo">{run.repo}</span>
      <strong className="sc-title">{run.title}</strong>
      <span className="sc-commit mono">
        <Icon name="commit" size={12} /> {shortSha(run.commit, 10)}
      </span>
      <span className="sc-tools">
        {ws === undefined ? (
          <span className="muted small">Reading receipts…</span>
        ) : ws === null ? (
          <span className="muted small">Receipts unavailable</span>
        ) : (
          tools.map(([t, s]) => (
            <span
              key={t}
              className={
                "tool-chip " + (s === "complete" ? "tc-ok" : "tc-partial")
              }
              title={s}
            >
              <i aria-hidden="true" />
              {t}
              <span className="sr-only"> {s}</span>
            </span>
          ))
        )}
      </span>
      <span className="sc-progress" aria-hidden="true">
        <span style={{ width: n ? `${(100 * decided) / n}%` : "0%" }} />
      </span>
      <span className="sc-foot">
        {decided}/{n} decided by a human
        {tools.some(([, s]) => s !== "complete") && <em>Partial coverage</em>}
      </span>
    </Link>
  );
}
