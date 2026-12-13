import { useMemo, useState, type FormEvent } from "react";
import {
  Link,
  Navigate,
  useNavigate,
  useParams,
  useSearchParams,
} from "react-router-dom";
import {
  ApiError,
  forgetWorkspace,
  post,
  useAllRuns,
  useResource,
} from "../lib/api";
import { explain } from "../lib/errors";
import {
  formatTime,
  humanize,
  levelRank,
  plural,
  relativeTime,
  shortSha,
  STATE_NOTES,
} from "../lib/format";
import { LEGACY_VIEWS } from "../links";
import { enc, repoPath, roomPath, runPath } from "../lib/query";
import type { Investigation, PipelineAttempt, Workspace } from "../lib/types";
import { useTitle } from "../Shell";
import { Icon, type IconName } from "../ui/icons";
import {
  Badge,
  Empty,
  ExternalLink,
  KV,
  Level,
  Load,
  Notice,
  Sha,
  State,
  Tabs,
} from "../ui/kit";
import { DependencyView } from "./Dependencies";
import { AuditJobs } from "./Job";
import { RunAgentReceipts } from "./Agents";
import { RepoAvatar } from "./Scans";
import "./run.css";

const TABS = [
  "overview",
  "findings",
  "evidence",
  "coverage",
  "jobs",
  "agents",
  "pipelines",
  "dependencies",
  "compliance",
  "submit",
] as const;
type Tab = (typeof TABS)[number];

const LIFE = [
  ["open", "Open"],
  ["investigating", "Investigating"],
  ["awaiting_evidence", "Awaiting evidence"],
  ["reviewed", "Reviewed"],
] as const;

export function Run() {
  const { run = "" } = useParams();
  const [params] = useSearchParams();
  const legacy = params.get("view");
  const res = useResource<Workspace>(`/api/workspace/${enc(run)}`);
  const tab = (TABS as readonly string[]).includes(params.get("tab") || "")
    ? (params.get("tab") as Tab)
    : "overview";
  useTitle(
    res.data ? `${res.data.repo} @ ${shortSha(res.data.commit)}` : "Scan",
  );
  if (legacy && LEGACY_VIEWS[legacy])
    return <Navigate replace to={runPath(run, LEGACY_VIEWS[legacy])} />;
  return (
    <div className="page run-page">
      <Load res={res} context="this scan" label="Loading scan" rows={8}>
        {(ws) => (
          <>
            <RunHeader run={run} ws={ws} showAuditLink={tab !== "jobs"} />
            <div className="run-tabs">
              <Tabs
                label="Scan sections"
                current={tab}
                hrefFor={(t) => runPath(run, t)}
                tabs={[
                  { id: "overview", label: "Overview" },
                  {
                    id: "findings",
                    label: "Investigations",
                    count: ws.investigations.length,
                  },
                  {
                    id: "evidence",
                    label: "Evidence",
                    count: ws.investigations.reduce(
                      (n, i) => n + i.evidence.length,
                      0,
                    ),
                  },
                  { id: "coverage", label: "Coverage" },
                  { id: "jobs", label: "Audit jobs" },
                  { id: "agents", label: "Agent receipts" },
                  { id: "pipelines", label: "Pipeline" },
                  { id: "dependencies", label: "Dependencies" },
                  {
                    id: "compliance",
                    label: "ASVS",
                    count: ws.investigations.filter((i) => i.asvs_assessment)
                      .length,
                  },
                  {
                    id: "submit",
                    label: "Report a finding",
                    hidden: !ws.can_review,
                  },
                ]}
              />
            </div>
            <div className="tab-body">
              {tab === "overview" && <Overview run={run} ws={ws} />}
              {tab === "findings" && <Findings run={run} ws={ws} />}
              {tab === "evidence" && <EvidenceExplorer run={run} ws={ws} />}
              {tab === "coverage" && <CoverageView ws={ws} />}
              {tab === "jobs" && <AuditJobs run={run} ws={ws} />}
              {tab === "agents" && <RunAgentReceipts run={run} />}
              {tab === "pipelines" && <PipelineView run={run} ws={ws} />}
              {tab === "dependencies" && <DependencyView run={run} />}
              {tab === "compliance" && <Compliance run={run} ws={ws} />}
              {tab === "submit" && ws.can_review && <Intake run={run} />}
            </div>
          </>
        )}
      </Load>
    </div>
  );
}

function ToolChips({ ws }: { ws: Workspace }) {
  return (
    <span className="chip-row">
      {Object.entries(ws.tools).map(([tool, status]) => (
        <span
          key={tool}
          className={
            "tool-chip " + (status === "complete" ? "tc-ok" : "tc-partial")
          }
          title={STATE_NOTES[status]}
        >
          <i aria-hidden="true" />
          {tool}
          <span className="chip-state">{humanize(status)}</span>
        </span>
      ))}
    </span>
  );
}

function RunHeader({
  run,
  ws,
  showAuditLink,
}: {
  run: string;
  ws: Workspace;
  showAuditLink: boolean;
}) {
  const all = useAllRuns();
  const summary = all.data?.runs.find((r) => r.id === run);
  const tools = Object.values(ws.tools);
  const complete = tools.filter((s) => s === "complete").length;
  return (
    <header className="run-hero">
      <div className="run-hero-main">
        <RepoAvatar repo={ws.repo} size={56} />
        <div className="run-hero-text">
          <nav className="run-crumbs" aria-label="Breadcrumb">
            <Link to="/scans">Scans</Link>
            <Icon name="chevron" size={12} />
            <Link to={repoPath(ws.repo)}>{ws.repo}</Link>
          </nav>
          <h1>{summary?.title || ws.repo}</h1>
          <div className="run-chips">
            <span className="rev-chip">
              <Icon name="commit" size={12} />
              <Sha value={ws.commit} n={10} />
            </span>
            <span className="meta-chip">
              Run <Sha value={run} n={10} />
            </span>
            {ws.pipeline && (
              <span
                className={
                  "meta-chip pipe-chip pipe-" +
                  (ws.pipeline.conclusion === "success" ? "ok" : "bad")
                }
              >
                <Icon name="activity" size={12} /> Pipeline #{ws.pipeline.id} ·{" "}
                {humanize(ws.pipeline.conclusion)}
              </span>
            )}
          </div>
        </div>
      </div>
      <div className="run-hero-side">
        {showAuditLink && ws.can_review && (
          <Link className="primary" to={runPath(run, "jobs")}>
            <Icon name="agent" size={14} /> Run agents
          </Link>
        )}
        <Exports run={run} />
        <ToolChips ws={ws} />
        <span className="small muted">
          {complete} of {tools.length} scanner receipts complete
        </span>
      </div>
    </header>
  );
}

export function Exports({ run }: { run: string }) {
  return (
    <div className="run-kit">
      <div className="row-actions export-actions">
        <a
          className="button"
          href={`/report.md?run=${enc(run)}`}
          download={`report-${run.slice(0, 8)}.md`}
        >
          <Icon name="report" size={14} /> Markdown
        </a>
        <a
          className="button"
          href={`/report.sarif?run=${enc(run)}`}
          download={`report-${run.slice(0, 8)}.sarif`}
        >
          <Icon name="file" size={14} /> SARIF
        </a>
        <ExternalLink href={`/?run=${enc(run)}`}>Original report</ExternalLink>
      </div>
    </div>
  );
}

function counts(ws: Workspace) {
  const by = (f: (i: Investigation) => string) =>
    ws.investigations.reduce<Record<string, number>>(
      (m, i) => ((m[f(i)] = (m[f(i)] || 0) + 1), m),
      {},
    );
  return {
    status: by((i) => i.status),
    priority: by((i) => i.priority || i.proposed_severity || "unknown"),
    decided: ws.investigations.filter((i) => i.decision).length,
    openRequests: ws.investigations.filter((i) =>
      i.evidence_requests?.some((r) => !r.resolved),
    ),
    manual: ws.investigations.filter((i) => i.origin === "manual").length,
    unassigned: ws.investigations.filter((i) => !i.owner).length,
  };
}

function RunKpi({
  to,
  icon,
  tone,
  value,
  label,
  hint,
}: {
  to: string;
  icon: IconName;
  tone: string;
  value: number;
  label: string;
  hint: string;
}) {
  return (
    <Link to={to} className={"kpi kpi-" + tone}>
      <span className="kpi-icon" aria-hidden="true">
        <Icon name={icon} size={18} />
      </span>
      <span className="kpi-body">
        <span className="kpi-value">{value.toLocaleString("en")}</span>
        <span className="kpi-label">{label}</span>
        <span className="kpi-hint">{hint}</span>
      </span>
      <span className="kpi-go" aria-hidden="true">
        <Icon name="chevron" size={14} />
      </span>
    </Link>
  );
}

function Ring({
  data,
  total,
}: {
  data: Record<string, number>;
  total: number;
}) {
  const r = 52,
    c = 2 * Math.PI * r;
  let offset = 0;
  const gap = total > 1 ? 3 : 0;
  return (
    <svg
      className="life-ring"
      viewBox="0 0 136 136"
      role="img"
      aria-label={
        LIFE.map(([k, l]) => `${l} ${data[k] || 0}`).join(", ") + ` of ${total}`
      }
    >
      <circle cx="68" cy="68" r={r} className="lr-track" />
      {total
        ? LIFE.map(([k]) => {
            const len = ((data[k] || 0) / total) * c;
            if (!len) return null;
            const seg = (
              <circle
                key={k}
                cx="68"
                cy="68"
                r={r}
                className={"lr-seg seg-" + k}
                strokeDasharray={`${Math.max(0.5, len - gap)} ${c}`}
                strokeDashoffset={-offset}
              />
            );
            offset += len;
            return seg;
          })
        : null}
      <text x="68" y="66" className="lr-total">
        {total}
      </text>
      <text x="68" y="84" className="lr-caption">
        cases
      </text>
    </svg>
  );
}

function DependencyReceipt({ ws }: { ws: Workspace }) {
  const receipt = ws.personal_audit;
  if (!receipt) return null;
  return (
    <section className="ov-card" aria-labelledby="dependency-check-result">
      <header className="ov-head">
        <h2 id="dependency-check-result">Dependency check results</h2>
        <span className="muted">
          {new Date(receipt.checked_at).toLocaleString()}
        </span>
      </header>
      <div className="scanner-grid">
        <div className="scanner-tile">
          <strong>{receipt.packages_checked}</strong> package versions checked
        </div>
        <div className="scanner-tile">
          <strong>{receipt.matches}</strong> package advisory matches
        </div>
        <div className="scanner-tile">
          <strong>{receipt.entries_skipped}</strong> unsupported entries skipped
        </div>
      </div>
      <p className="small muted">
        OSV checks known npm advisories for the uploaded lockfile. Skipped
        entries and source code are outside this check.
      </p>
      <details>
        <summary>Execution receipt</summary>
        <dl className="personal-audit-receipt">
          <dt>Lockfile SHA-256</dt>
          <dd className="mono">{receipt.lockfile_sha256}</dd>
          <dt>OSV response SHA-256</dt>
          <dd className="mono">{receipt.osv_response_sha256}</dd>
        </dl>
      </details>
      {ws.investigations.length > 0 && (
        <ul className="personal-audit-advisories">
          {ws.investigations.slice(0, 8).map((item) => (
            <li key={item.id}>
              {item.title}{" "}
              <ExternalLink
                href={
                  "https://osv.dev/vulnerability/" + enc(item.evidence[0].rule)
                }
              >
                OSV advisory
              </ExternalLink>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Overview({ run, ws }: { run: string; ws: Workspace }) {
  const c = counts(ws);
  const total = ws.investigations.length;
  const incomplete = Object.entries(ws.tools).filter(
    ([, s]) => s !== "complete",
  );
  const findings = runPath(run, "findings");
  return (
    <div className="run-overview">
      <DependencyReceipt ws={ws} />
      {!ws.personal_audit && incomplete.length > 0 && (
        <Notice
          tone="warn"
          title={`Partial coverage: ${incomplete.map(([t]) => t).join(", ")}`}
        >
          {STATE_NOTES.incomplete}{" "}
          <Link to={runPath(run, "coverage")}>Inspect receipts</Link>.
        </Notice>
      )}
      {!ws.personal_audit &&
        total === 0 &&
        incomplete.length === 0 &&
        Object.keys(ws.tools).length > 0 && (
          <div className="zero-result-summary" role="status">
            <span className="zero-result-mark" aria-hidden="true">
              0
            </span>
            <div>
              <strong>No review cases were created from this report.</strong>
              <p>
                A zero case count applies only to this report. Inspect each
                scanner receipt for artifact coverage; it is not a pass or proof
                that the whole repository was covered.
              </p>
            </div>
            <Link to={runPath(run, "coverage")}>View coverage receipts</Link>
          </div>
        )}
      {total > 0 && (
        <div className="finding-summary" role="status">
          <strong>
            {total} review {total === 1 ? "case" : "cases"} recorded
          </strong>
          <span>
            Scanner observations need human review; severity is a signal, not a
            decision.
          </span>
          <Link to={findings}>Inspect cases</Link>
        </div>
      )}
      <div className="kpis">
        <RunKpi
          to={findings}
          icon="layers"
          tone="violet"
          value={total}
          label="Investigations"
          hint={`${c.manual} engineer-reported`}
        />
        <Link to={findings + "&status=reviewed"} className="kpi kpi-teal">
          <DecisionRing decided={c.decided} total={total} />
          <span className="kpi-body">
            <span className="kpi-value">{c.decided}</span>
            <span className="kpi-label">Human decisions</span>
            <span className="kpi-hint">of {total} cases</span>
          </span>
          <span className="kpi-go" aria-hidden="true">
            <Icon name="chevron" size={14} />
          </span>
        </Link>
        <RunKpi
          to={findings + "&status=awaiting_evidence"}
          icon="clock"
          tone="amber"
          value={c.status.awaiting_evidence || 0}
          label="Awaiting evidence"
          hint="Blocked on a response"
        />
        <RunKpi
          to={findings}
          icon="user"
          tone="error"
          value={c.unassigned}
          label="Unassigned"
          hint="No owner yet"
        />
      </div>
      <div className="run-grid">
        <section className="ov-card" aria-labelledby="life-h">
          <header className="ov-head">
            <h2 id="life-h">Lifecycle</h2>
            <Link to={findings}>Investigations</Link>
          </header>
          <div className="life-split">
            <Ring data={c.status} total={total} />
            <ul className="life-legend">
              {LIFE.map(([k, l]) => (
                <li key={k} className={"ll-" + k}>
                  <i aria-hidden="true" />
                  <span>{l}</span>
                  <b>{c.status[k] || 0}</b>
                  <em>
                    {total ? Math.round((100 * (c.status[k] || 0)) / total) : 0}
                    %
                  </em>
                </li>
              ))}
            </ul>
          </div>
        </section>
        <section className="ov-card" aria-labelledby="prio-h">
          <header className="ov-head">
            <h2 id="prio-h">Scanner priority</h2>
            <span className="small muted">Machine-assigned</span>
          </header>
          <Bars
            data={c.priority}
            order={["error", "warning", "note", "unknown"]}
          />
        </section>
        <section className="ov-card span-2" aria-labelledby="scn-h">
          <header className="ov-head">
            <h2 id="scn-h">Scanners in this report</h2>
            <Link to={runPath(run, "coverage")}>Coverage receipts</Link>
          </header>
          <div className="scanner-grid">
            {Object.entries(ws.tools).map(([tool, status]) => {
              const head = ws.coverage?.[tool]?.head;
              const obs = ws.investigations.reduce(
                (n, i) => n + i.evidence.filter((o) => o.tool === tool).length,
                0,
              );
              return (
                <div
                  key={tool}
                  className={
                    "scanner-tile " + (status === "complete" ? "ok" : "partial")
                  }
                >
                  <span className="st-head">
                    <span className="st-icon" aria-hidden="true">
                      <Icon
                        name={tool === "gitleaks" ? "lock" : "scan"}
                        size={15}
                      />
                    </span>
                    <strong className="mono">{tool}</strong>
                    <State value={status} />
                  </span>
                  <span className="st-stats">
                    <span>
                      <b>{obs}</b> linked observations
                    </span>
                    <span>
                      <b>{head ? head.results_read : "—"}</b> results read
                    </span>
                  </span>
                  {head?.issues.length ? (
                    <span className="chip-row">
                      {head.issues.map((x) => (
                        <Badge key={x} tone="warn">
                          {humanize(x)}
                        </Badge>
                      ))}
                    </span>
                  ) : (
                    <span className="small muted">No diagnostics recorded</span>
                  )}
                </div>
              );
            })}
          </div>
        </section>
        <section className="ov-card" aria-labelledby="req-h">
          <header className="ov-head">
            <h2 id="req-h">Outstanding evidence requests</h2>
            <span className="count">{c.openRequests.length}</span>
          </header>
          {c.openRequests.length ? (
            <ul className="req-list">
              {c.openRequests.map((i) => (
                <li key={i.id}>
                  <span className="req-icon" aria-hidden="true">
                    <Icon name="clock" size={14} />
                  </span>
                  <span>
                    <Link to={roomPath(run, i.id)}>{i.title}</Link>
                    <small>
                      {i.evidence_requests!.filter((r) => !r.resolved)[0]?.text}
                    </small>
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <Empty title="No open evidence requests" icon="check" />
          )}
        </section>
        <section className="ov-card" aria-labelledby="pl-h">
          <header className="ov-head">
            <h2 id="pl-h">Pipeline</h2>
            <Link to={runPath(run, "pipelines")}>Attempt history</Link>
          </header>
          {ws.pipeline ? (
            <div className="pipe-summary">
              <span
                className={
                  "pipe-badge " +
                  (ws.pipeline.conclusion === "success" ? "ok" : "bad")
                }
                aria-hidden="true"
              >
                <Icon
                  name={
                    ws.pipeline.conclusion === "success" ? "check" : "alert"
                  }
                  size={18}
                />
              </span>
              <span>
                <strong>Pipeline #{ws.pipeline.id}</strong>
                <span className="small muted">
                  Latest published conclusion:{" "}
                  <State value={ws.pipeline.conclusion} />
                </span>
              </span>
            </div>
          ) : (
            <Empty title="No pipeline receipt">
              No pipeline receipt was published with this scan.
            </Empty>
          )}
        </section>
      </div>
    </div>
  );
}

function DecisionRing({ decided, total }: { decided: number; total: number }) {
  const r = 22,
    c = 2 * Math.PI * r;
  const pct = total ? decided / total : 0;
  return (
    <svg className="kpi-ring" viewBox="0 0 56 56" aria-hidden="true">
      <circle cx="28" cy="28" r={r} className="ring-track" />
      <circle
        cx="28"
        cy="28"
        r={r}
        className="ring-fill"
        strokeDasharray={`${pct * c} ${c}`}
      />
    </svg>
  );
}

export function Bars({
  data,
  order,
}: {
  data: Record<string, number>;
  order: string[];
}) {
  const keys = [
    ...order.filter((k) => k in data),
    ...Object.keys(data).filter((k) => !order.includes(k)),
  ];
  const max = Math.max(1, ...Object.values(data));
  if (!keys.length) return <p className="muted small">None</p>;
  return (
    <dl className="meter-list">
      {keys.map((k) => (
        <div key={k} className={"meter meter-" + k}>
          <dt>
            <span className="meter-sq" aria-hidden="true">
              {k[0]?.toUpperCase()}
            </span>
            {humanize(k)}
          </dt>
          <dd>
            <span className="meter-track" aria-hidden="true">
              <span style={{ width: `${(100 * data[k]) / max}%` }} />
            </span>
            <b>{data[k]}</b>
          </dd>
        </div>
      ))}
    </dl>
  );
}

function SevSquare({ level }: { level: string }) {
  const k = ["error", "warning", "note"].includes(level) ? level : "unknown";
  return (
    <span
      className={"sev-sq sev-" + k}
      title={humanize(level)}
      aria-hidden="true"
    >
      {k === "unknown" ? "?" : k[0].toUpperCase()}
    </span>
  );
}

function setParam(
  params: URLSearchParams,
  setParams: (p: URLSearchParams, o: { replace: boolean }) => void,
  k: string,
  v: string,
) {
  const n = new URLSearchParams(params);
  if (v) n.set(k, v);
  else n.delete(k);
  setParams(n, { replace: true });
}

function Findings({ run, ws }: { run: string; ws: Workspace }) {
  const [params, setParams] = useSearchParams();
  const q = params.get("q") || "",
    status = params.get("status") || "";
  const set = (k: string, v: string) => setParam(params, setParams, k, v);
  const rows = useMemo(
    () =>
      ws.investigations
        .filter(
          (i) =>
            (!status || i.status === status) &&
            `${i.title} ${i.file} ${i.family} ${i.owner}`
              .toLowerCase()
              .includes(q.toLowerCase()),
        )
        .sort(
          (a, b) =>
            levelRank(a.priority || a.proposed_severity) -
            levelRank(b.priority || b.proposed_severity),
        ),
    [ws, q, status],
  );
  return (
    <section className="ov-card run-section">
      <div className="toolbar">
        <label className="search">
          <Icon name="search" size={14} />
          <span className="sr-only">Filter investigations</span>
          <input
            data-page-search
            type="search"
            value={q}
            placeholder="Filter title, file, family, owner"
            onChange={(e) => set("q", e.target.value)}
          />
        </label>
        <div className="segmented" role="group" aria-label="Lifecycle status">
          {["", ...LIFE.map(([k]) => k)].map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={status === s}
              onClick={() => set("status", s)}
            >
              {s ? humanize(s) : "All"}
            </button>
          ))}
        </div>
        <span className="small muted">
          {plural(rows.length, "investigation")}
        </span>
      </div>
      {rows.length ? (
        <div className="table-wrap flush">
          <table className="grid">
            <thead>
              <tr>
                <th scope="col">Priority</th>
                <th scope="col">Investigation</th>
                <th scope="col">Tools</th>
                <th scope="col">Status</th>
                <th scope="col">Owner</th>
                <th scope="col">Human decision</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((i) => (
                <tr key={i.id}>
                  <td>
                    <Level
                      level={i.priority || i.proposed_severity}
                      source={i.origin === "manual" ? "proposed" : "scanner"}
                    />
                  </td>
                  <td className="cell-title">
                    <Link to={roomPath(run, i.id)}>{i.title}</Link>
                    <span className="sub mono">
                      {i.origin === "manual"
                        ? "Engineer report"
                        : `${i.file}:${i.line}`}
                    </span>
                  </td>
                  <td>
                    <span className="chip-row">
                      {[...new Set(i.evidence.map((o) => o.tool))].map((t) => (
                        <span key={t} className="tool-chip">
                          {t}
                        </span>
                      ))}
                      {!i.evidence.length && <span className="muted">—</span>}
                    </span>
                  </td>
                  <td>
                    <State value={i.status} />
                  </td>
                  <td>
                    {i.owner ? (
                      <span className="owner-chip">
                        <span aria-hidden="true">
                          {i.owner[0].toUpperCase()}
                        </span>
                        {i.owner}
                      </span>
                    ) : (
                      <span className="muted">Unassigned</span>
                    )}
                  </td>
                  <td>
                    {i.decision ? (
                      <span className={"decision-pill dp-" + i.decision.status}>
                        {humanize(i.decision.status)} ·{" "}
                        {humanize(i.decision.priority)}
                      </span>
                    ) : (
                      <span className="muted">None</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty title="No investigations match" />
      )}
    </section>
  );
}

function EvidenceExplorer({ run, ws }: { run: string; ws: Workspace }) {
  const [params, setParams] = useSearchParams();
  const tool = params.get("tool") || "",
    q = params.get("q") || "";
  const all = ws.investigations.flatMap((item) =>
    item.evidence.map((obs, index) => ({ item, obs, index })),
  );
  const rows = all.filter(
    ({ obs }) =>
      (!tool || obs.tool === tool) &&
      `${obs.file} ${obs.rule} ${obs.source_ref}`
        .toLowerCase()
        .includes(q.toLowerCase()),
  );
  const set = (k: string, v: string) => setParam(params, setParams, k, v);
  return (
    <section className="ov-card run-section">
      <header className="ov-head">
        <h2>Original scanner records</h2>
        <span className="small muted">
          Addressable by artifact digest and JSON pointer · immutable
        </span>
      </header>
      <div className="toolbar">
        <label className="search">
          <Icon name="search" size={14} />
          <span className="sr-only">Filter observations</span>
          <input
            data-page-search
            type="search"
            value={q}
            placeholder="Filter file, rule, artifact reference"
            onChange={(e) => set("q", e.target.value)}
          />
        </label>
        <div className="segmented" role="group" aria-label="Scanner">
          {["", ...Object.keys(ws.tools)].map((t) => (
            <button
              key={t}
              type="button"
              aria-pressed={tool === t}
              onClick={() => set("tool", t)}
            >
              {t || "All tools"}
              <span className="seg-count">
                {t ? all.filter((r) => r.obs.tool === t).length : all.length}
              </span>
            </button>
          ))}
        </div>
        <span className="small muted">
          {plural(rows.length, "observation")}
        </span>
      </div>
      {rows.length ? (
        <div className="table-wrap flush">
          <table className="grid">
            <thead>
              <tr>
                <th scope="col">Tool / rule</th>
                <th scope="col">Location</th>
                <th scope="col">Severity</th>
                <th scope="col">Baseline</th>
                <th scope="col">Artifact reference</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ item, obs, index }) => (
                <tr key={item.id + ":" + index}>
                  <td>
                    <span className="tool-rule">
                      <SevSquare level={obs.severity} />
                      <span>
                        <span className="mono tr-tool">
                          {obs.tool}
                          {obs.tool === "gitleaks" && (
                            <Badge
                              tone="warn"
                              title="Source withheld for secret candidates"
                            >
                              Restricted
                            </Badge>
                          )}
                        </span>
                        <span className="sub mono">{obs.rule}</span>
                      </span>
                    </span>
                  </td>
                  <td className="mono small">
                    <Link to={`${roomPath(run, item.id)}?observation=${index}`}>
                      {obs.file}:{obs.line}
                    </Link>
                  </td>
                  <td>
                    <Level level={obs.severity} />
                    <span className="sub small muted">
                      raw {obs.raw_severity ?? "omitted"}
                    </span>
                  </td>
                  <td>
                    <span
                      className={
                        "base-pill " +
                        (obs.state === "New"
                          ? "bp-new"
                          : obs.state === "Existing"
                            ? "bp-existing"
                            : "bp-unknown")
                      }
                    >
                      {obs.state}
                    </span>
                  </td>
                  <td className="mono small ref">
                    {obs.source_ref || "Not recorded"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty title="No observations match" />
      )}
    </section>
  );
}

export function CoverageView({ ws }: { ws: Workspace }) {
  if (ws.personal_audit) return <DependencyReceipt ws={ws} />;
  const tools = Object.entries(ws.tools);
  const maxRead = Math.max(
    1,
    ...tools.flatMap(([t]) =>
      (["base", "head"] as const).map(
        (s) => ws.coverage?.[t]?.[s]?.results_read || 0,
      ),
    ),
  );
  return (
    <div className="stack">
      <p className="lede small">
        Scanner receipts for the compared base and head artifacts. A tool with
        diagnostics is incomplete; its silence is not evidence of absence.
      </p>
      <div className="coverage-grid">
        {tools.map(([tool, status]) => {
          const sides = ws.coverage?.[tool];
          return (
            <section
              key={tool}
              className={
                "cov-card " + (status === "complete" ? "ok" : "partial")
              }
              aria-labelledby={"cov-" + tool}
            >
              <header className="cov-head">
                <span className="st-icon" aria-hidden="true">
                  <Icon
                    name={tool === "gitleaks" ? "lock" : "scan"}
                    size={16}
                  />
                </span>
                <h2 id={"cov-" + tool} className="mono">
                  {tool}
                </h2>
                <State value={status} />
              </header>
              {sides ? (
                (["base", "head"] as const)
                  .filter((s) => sides[s])
                  .map((side) => {
                    const rec = sides[side]!;
                    return (
                      <div key={side} className="cov-side">
                        <span className="cov-label">{humanize(side)}</span>
                        <span className="cov-digest">
                          {rec.sha256 ? (
                            <Sha value={rec.sha256} n={12} />
                          ) : (
                            <span className="muted">Missing artifact</span>
                          )}
                        </span>
                        <span className="cov-read">
                          <span className="meter-track" aria-hidden="true">
                            <span
                              style={{
                                width: `${(100 * rec.results_read) / maxRead}%`,
                              }}
                            />
                          </span>
                          <b>{rec.results_read}</b> results read
                        </span>
                        <span className="chip-row">
                          {rec.issues.length ? (
                            rec.issues.map((x) => (
                              <Badge key={x} tone="warn">
                                {humanize(x)}
                              </Badge>
                            ))
                          ) : status === "complete" &&
                            rec.results_read === 0 ? (
                            <Badge tone="ok">Completed · 0 results read</Badge>
                          ) : status === "complete" ? (
                            <Badge tone="ok">Completed · no diagnostics</Badge>
                          ) : (
                            <Badge tone="warn">
                              No diagnostics is not a coverage check
                            </Badge>
                          )}
                        </span>
                      </div>
                    );
                  })
              ) : (
                <p className="small muted">No receipt published.</p>
              )}
            </section>
          );
        })}
      </div>
      {!ws.coverage && (
        <Notice title="No coverage receipts">
          This report predates receipt publication or was published without
          them.
        </Notice>
      )}
    </div>
  );
}

function PipelineView({ run, ws }: { run: string; ws: Workspace }) {
  const res = useResource<PipelineAttempt[]>(
    `/api/workspace/${enc(run)}/pipelines`,
  );
  return (
    <div className="stack">
      <Notice title="Historical receipts">
        Attempts are publisher receipts recorded locally. They are not a live
        status from the code host.
      </Notice>
      <Load res={res} context="pipeline history">
        {(rows) =>
          rows.length ? (
            <ol className="attempt-timeline">
              {rows.map((r) => {
                const state = r.receipt.conclusion || r.receipt.status;
                return (
                  <li
                    key={[r.receipt.id, r.receipt.attempt, r.version].join("/")}
                    className={"attempt at-" + state}
                  >
                    <span className="at-node" aria-hidden="true">
                      <Icon
                        name={
                          state === "success"
                            ? "check"
                            : state === "in_progress" || state === "queued"
                              ? "clock"
                              : "alert"
                        }
                        size={14}
                      />
                    </span>
                    <div className="at-card">
                      <div className="at-top">
                        <strong className="mono">
                          #{r.receipt.id} · attempt {r.receipt.attempt}
                        </strong>
                        <State value={state} />
                        {/^[\w.-]+\/[\w.-]+$/.test(r.receipt.repo) && (
                          <ExternalLink
                            href={`https://github.com/${r.receipt.repo}/actions/runs/${r.receipt.id}/attempts/${r.receipt.attempt}`}
                          >
                            GitHub attempt
                          </ExternalLink>
                        )}
                      </div>
                      <div className="at-meta">
                        <span className="rev-chip">
                          <Icon name="commit" size={12} />
                          <Sha value={r.receipt.commit} n={10} />
                        </span>
                        {r.receipt.commit !== ws.commit && (
                          <Badge tone="error">Differs from scan</Badge>
                        )}
                        <span>
                          Receipt v{r.version} · {r.publisher}
                        </span>
                        <span title={formatTime(r.recorded_at)}>
                          {relativeTime(r.recorded_at)}
                        </span>
                      </div>
                    </div>
                  </li>
                );
              })}
            </ol>
          ) : (
            <Empty title="No pipeline attempts published">
              A trusted publisher has not recorded attempt receipts for this
              scan.
            </Empty>
          )
        }
      </Load>
    </div>
  );
}

export function Compliance({ run, ws }: { run: string; ws: Workspace }) {
  const mapped = ws.investigations.filter(
    (i) => i.asvs_assessment || i.asvs_topic,
  );
  if (!mapped.length)
    return (
      <Empty title="No ASVS mappings for this revision">
        No investigated rule family maps to a requirement in this release.
      </Empty>
    );
  return (
    <div className="run-kit">
      <div className="asvs-grid">
        {mapped.map((i) => (
          <article key={i.id} className="asvs-card">
            <header>
              <span className="asvs-badge mono">
                {i.asvs_assessment?.id || i.asvs_topic}
              </span>
              {i.asvs_assessment && (
                <span className="small muted">
                  Level {i.asvs_assessment.level}
                </span>
              )}
              <State value={i.asvs_assessment?.status || "not_assessed"} note />
            </header>
            <p className="asvs-question">{i.asvs_assessment?.question}</p>
            <Link to={roomPath(run, i.id)} className="asvs-case">
              {i.title}
            </Link>
            <footer>
              <span className="small muted">Human decision</span>
              {i.decision ? (
                <span className={"decision-pill dp-" + i.decision.status}>
                  {humanize(i.decision.status)} by {i.decision.reviewer}
                </span>
              ) : (
                <span className="small">Pending review</span>
              )}
            </footer>
          </article>
        ))}
      </div>
    </div>
  );
}

function Intake({ run }: { run: string }) {
  const navigate = useNavigate();
  const [form, setForm] = useState({
    title: "",
    description: "",
    proposed_severity: "warning",
  });
  const [token, setToken] = useState<{ content: string; key: string }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError>();
  async function send(e: FormEvent) {
    e.preventDefault();
    const content = JSON.stringify(form);
    // Retrying identical content reuses the idempotency key, so a lost response cannot create a duplicate.
    const key = token?.content === content ? token.key : crypto.randomUUID();
    setToken({ content, key });
    setBusy(true);
    setError(undefined);
    try {
      const r = await post<{ id: string }>(
        `/api/workspace/${enc(run)}/reports`,
        form,
        { "Idempotency-Key": key },
      );
      forgetWorkspace(run);
      navigate(roomPath(run, r.id));
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="ov-card intake-card" onSubmit={send}>
      <header className="intake-head">
        <span className="kpi-icon" aria-hidden="true">
          <Icon name="file" size={18} />
        </span>
        <div>
          <h2>Report a finding without scanner evidence</h2>
          <p className="hint">
            Creates an engineer-reported investigation in this revision. It is
            labelled as a report, never as a scanner observation.
          </p>
        </div>
      </header>
      <label>
        Title
        <input
          value={form.title}
          minLength={3}
          maxLength={160}
          required
          onChange={(e) => setForm({ ...form, title: e.target.value })}
        />
      </label>
      <label>
        Description
        <textarea
          rows={5}
          value={form.description}
          minLength={3}
          maxLength={2000}
          required
          onChange={(e) => setForm({ ...form, description: e.target.value })}
        />
      </label>
      <fieldset className="sev-pick">
        <legend>Proposed severity</legend>
        {["error", "warning", "note"].map((v) => (
          <label
            key={v}
            className={
              "sev-option sev-opt-" +
              v +
              (form.proposed_severity === v ? " checked" : "")
            }
          >
            <input
              type="radio"
              name="proposed_severity"
              value={v}
              checked={form.proposed_severity === v}
              onChange={() => setForm({ ...form, proposed_severity: v })}
            />
            <SevSquare level={v} />
            {humanize(v)}
          </label>
        ))}
      </fieldset>
      {error && (
        <p className="outcome outcome-error" role="alert">
          {explain(error.status, error.detail).title}.{" "}
          {explain(error.status, error.detail).body}
        </p>
      )}
      <button className="primary" disabled={busy}>
        Submit report
      </button>
    </form>
  );
}

export function KVRun({ ws, run }: { ws: Workspace; run: string }) {
  return (
    <KV
      items={[
        ["Repository", <Link to={repoPath(ws.repo)}>{ws.repo}</Link>],
        ["Revision", <Sha value={ws.commit} />],
        ["Run", <Link to={runPath(run)}>{run}</Link>],
      ]}
    />
  );
}
