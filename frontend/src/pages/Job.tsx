import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ApiError,
  post,
  useResource,
  useSticky,
  type Resource,
} from "../lib/api";
import { explain } from "../lib/errors";
import {
  formatDuration,
  formatTime,
  humanize,
  shortSha,
  STATE_NOTES,
} from "../lib/format";
import { enc, jobPath, roomPath, runPath } from "../lib/query";
import type {
  AuditJob,
  CourseReceipt as CourseEvidence,
  JobIntegrations,
  JobTrace,
  StageBase,
  Workspace,
} from "../lib/types";
import { useTitle } from "../Shell";
import { Icon, type IconName } from "../ui/icons";
import {
  Badge,
  Empty,
  Json,
  Load,
  Mono,
  Notice,
  Problem,
  Sha,
  State,
} from "../ui/kit";
import { RepoAvatar } from "./Scans";
import "./run.css";
import "./outcomes.css";

function freshScanner(profile: string) {
  if (profile.startsWith("fresh_pmd:")) return "PMD";
  if (profile.startsWith("fresh_semgrep:")) return "Semgrep";
  if (profile.startsWith("fresh_java_pair:")) return "PMD + Semgrep";
  if (profile.startsWith("fresh_bandit:")) return "Bandit";
  return undefined;
}

function profileName(profile: string) {
  const scanner = freshScanner(profile);
  if (scanner) return `Fresh ${scanner} audit`;
  if (profile.startsWith("public_course_mcp:")) return "Public course MCP";
  return humanize(profile);
}

export const STAGES = [
  {
    key: "collect",
    role: "A1",
    name: "Collect",
    agent: "Lanceur-Analyseurs",
    what: "Reads admitted scanner artifacts and their receipts.",
  },
  {
    key: "correlate",
    role: "A2",
    name: "Correlate",
    agent: "Déduplicateur",
    what: "Groups observations by exact identity; never by guesswork.",
  },
  {
    key: "investigate",
    role: "A3",
    name: "Investigate",
    agent: "Évaluateur-Sévérité",
    what: "Checks severity disagreement and routes source tools.",
  },
  {
    key: "report",
    role: "A4",
    name: "Report",
    agent: "Rédacteur-ASVS",
    what: "Maps requirements and hands every case to human review.",
  },
] as const;

const STAGE_ICON: Record<string, IconName> = {
  collect: "scan",
  correlate: "layers",
  investigate: "search",
  report: "report",
};

const PROFILES: [string, string, string, IconName][] = [
  [
    "admitted_evidence",
    "Admitted evidence",
    "Re-reads the evidence already published with this scan.",
    "file",
  ],
  [
    "public_course_mcp",
    "Public course MCP",
    "Investigates the pinned public receipt with the local MCP server.",
    "agent",
  ],
  [
    "public_course_analytics",
    "Public course analytics",
    "Runs the deterministic aggregate on the pinned guest image.",
    "intel",
  ],
];

export function useAuditJobs(run: string | null) {
  return useResource<AuditJob[]>(
    run ? `/api/workspace/${enc(run)}/audit-jobs` : null,
  );
}

export function LaunchJob({
  run,
  ws,
  jobs,
}: {
  run: string;
  ws: Workspace;
  jobs: Resource<AuditJob[]>;
}) {
  const navigate = useNavigate();
  const [selected, setSelected] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError>();
  const restricted = "gitleaks" in ws.tools;
  const profiles = useResource<{ available: string[] }>(
    ws.can_review && !restricted
      ? `/api/workspace/${enc(run)}/audit-jobs/profiles`
      : null,
  );
  const available = profiles.data?.available ?? [];
  const profile =
    selected ??
    (available.includes("public_course_mcp")
      ? "public_course_mcp"
      : available[0]);
  const existing = jobs.data?.find(
    (job) => job.profile === profile && job.inference === "offline",
  );
  if (!ws.can_review) return null;
  async function start(fresh = false) {
    if (busy || !profile || !available.includes(profile) || !jobs.data) return;
    if (existing && !fresh) {
      navigate(jobPath(run, existing.id));
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const job = await post<AuditJob>(
        `/api/workspace/${enc(run)}/audit-jobs`,
        { profile, inference: "offline", ...(fresh ? { fresh: true } : {}) },
      );
      navigate(jobPath(run, job.id));
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  }
  if (restricted)
    return (
      <Notice title="Audit jobs are not available for restricted secret reports">
        The server requires the existing restricted workflow for gitleaks
        reports.
      </Notice>
    );
  return (
    <form
      className="ov-card launch-card"
      onSubmit={(event: FormEvent) => {
        event.preventDefault();
        void start();
      }}
      aria-label="Start an audit job"
    >
      <header className="ov-head">
        <h2>Run agents</h2>
        <span className="small muted">
          Collect → Correlate → Investigate → Report
        </span>
      </header>
      {profiles.error && (
        <Problem error={profiles.error} context="available audit profiles" />
      )}
      {jobs.error && (
        <Problem
          error={jobs.error}
          context="audit history"
          retry={jobs.reload}
        />
      )}
      <fieldset className="profile-grid" disabled={profiles.loading || busy}>
        <legend className="sr-only">Profile</legend>
        {PROFILES.map(([id, label, note, icon]) => {
          if (
            id !== "admitted_evidence" &&
            !available.includes(id) &&
            !(
              id === "public_course_analytics" &&
              available.includes("public_course_mcp")
            )
          )
            return null;
          const disabled = !available.includes(id);
          return (
            <label
              key={id}
              className={
                "profile-card" +
                (disabled ? " disabled" : "") +
                (profile === id ? " checked" : "")
              }
            >
              <input
                type="radio"
                name="profile"
                value={id}
                checked={profile === id}
                disabled={disabled}
                onChange={() => {
                  setSelected(id);
                  setError(undefined);
                }}
              />
              <span className="pc-icon" aria-hidden="true">
                <Icon name={icon} size={16} />
              </span>
              <span className="pc-text">
                <strong>{label}</strong>
                <small>
                  {id === "public_course_analytics" && disabled
                    ? "Unavailable on this deployment. The pinned analytics guest image has not been verified here."
                    : note}
                </small>
              </span>
            </label>
          );
        })}
      </fieldset>
      {existing ? (
        <p className="small muted" role="status">
          This profile already has a run. <State value={existing.status} /> ·{" "}
          {existing.cursor} of 4 stages recorded.
        </p>
      ) : (
        <p className="small muted">
          Runs offline on admitted evidence from the selected scan.
        </p>
      )}
      {error && <Problem error={error} context="this audit job" />}
      <div className="launch-foot">
        {profile === "public_course_mcp" && existing && (
          <button
            type="button"
            disabled={busy}
            onClick={() => void start(true)}
          >
            Run MCP again
          </button>
        )}
        <button
          className="primary"
          disabled={
            busy || !profile || !available.includes(profile) || !jobs.data
          }
        >
          <Icon name="agent" size={14} />{" "}
          {busy
            ? "Starting…"
            : existing?.status === "review_ready"
              ? "Open completed audit"
              : existing
                ? "Open audit"
                : "Run agents"}
        </button>
      </div>
    </form>
  );
}

function MiniStages({ cursor }: { cursor: number }) {
  return (
    <span className="mini-stages" aria-label={`${cursor} of 4 stages recorded`}>
      {STAGES.map((s, i) => (
        <span key={s.key} className={i < cursor ? "on" : ""} title={s.name} />
      ))}
      <b>{cursor}/4</b>
    </span>
  );
}

export function AuditJobs({ run, ws }: { run: string; ws: Workspace }) {
  const res = useAuditJobs(run);
  return (
    <div className="stack">
      {ws.can_review && <LaunchJob key={run} run={run} ws={ws} jobs={res} />}
      <JobList run={run} res={res} />
    </div>
  );
}

function JobList({ run, res }: { run: string; res: Resource<AuditJob[]> }) {
  return (
    <section className="ov-card run-section" aria-labelledby="jobs-h">
      <header className="ov-head">
        <h2 id="jobs-h">Audit jobs</h2>
        <button type="button" onClick={res.reload}>
          Refresh
        </button>
      </header>
      <Load res={res} context="audit jobs">
        {(jobs) =>
          jobs.length ? (
            <div className="table-wrap flush">
              <table className="grid">
                <thead>
                  <tr>
                    <th scope="col">Job</th>
                    <th scope="col">Profile</th>
                    <th scope="col">Inference</th>
                    <th scope="col">Status</th>
                    <th scope="col">Stages</th>
                    <th scope="col">Issue</th>
                  </tr>
                </thead>
                <tbody>
                  {jobs.map((j) => (
                    <tr key={j.id}>
                      <td>
                        <Link className="mono job-link" to={jobPath(run, j.id)}>
                          {j.id.slice(0, 12)}
                        </Link>
                      </td>
                      <td>{profileName(j.profile)}</td>
                      <td>
                        <span className={"inf-pill inf-" + j.inference}>
                          {humanize(j.inference)}
                        </span>
                      </td>
                      <td>
                        <State value={j.status} />
                      </td>
                      <td>
                        <MiniStages cursor={j.cursor} />
                      </td>
                      <td className="small">
                        {j.issue ? (
                          humanize(j.issue)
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
            <Empty title="No audit jobs for this scan" />
          )
        }
      </Load>
    </section>
  );
}

export function Job() {
  const { run = "", job = "" } = useParams();
  const base = `/api/workspace/${enc(run)}/audit-jobs/${enc(job)}`;
  const res = useResource<AuditJob>(base);
  const ws = useResource<Workspace>(`/api/workspace/${enc(run)}`);
  const current = useSticky(res.data, base);
  const pending =
    res.data?.status === "queued" || res.data?.status === "running";
  const reload = res.reload;
  useEffect(() => {
    if (!pending) return;
    const timer = setTimeout(reload, 2000);
    return () => clearTimeout(timer);
  }, [pending, reload]);
  useTitle("Audit job " + job.slice(0, 8));
  return (
    <div className="page job-page">
      <Load
        res={
          current && !res.error
            ? { ...res, data: current, loading: false }
            : res
        }
        context="this audit job"
        rows={6}
      >
        {(j) => (
          <>
            <header className="run-hero job-hero">
              <div className="run-hero-main">
                {ws.data ? (
                  <RepoAvatar repo={ws.data.repo} size={52} />
                ) : (
                  <span
                    className="repo-avatar placeholder"
                    aria-hidden="true"
                  />
                )}
                <div className="run-hero-text">
                  <nav className="run-crumbs" aria-label="Breadcrumb">
                    <Link to={runPath(run, "jobs")}>
                      {ws.data?.repo || "Scan"}
                    </Link>
                    <Icon name="chevron" size={12} />
                    <span>Audit job</span>
                  </nav>
                  <h1>
                    Audit job{" "}
                    <span className="mono muted">{j.id.slice(0, 12)}</span>
                  </h1>
                  <div className="page-meta">
                    <State value={j.status} />
                    <span className="meta-chip">
                      <Icon name="file" size={12} /> {profileName(j.profile)}
                    </span>
                    <span className={"inf-pill inf-" + j.inference}>
                      {humanize(j.inference)} inference
                    </span>
                    <span className="meta-chip">
                      {freshScanner(j.profile)
                        ? "Input digest"
                        : "Report digest"}{" "}
                      <Sha value={j.source_sha} n={10} />
                    </span>
                    <span className="meta-chip">Version {j.version}</span>
                  </div>
                </div>
              </div>
              {ws.data?.can_review && (
                <div className="run-hero-side">
                  <Controls job={j} base={base} onDone={res.reload} />
                </div>
              )}
            </header>
            {j.issue && (
              <Notice tone="warn" title={humanize(j.issue)}>
                {j.issue === "uncertain_model_dispatch" ||
                j.issue === "checkpoint_integrity"
                  ? "Operator reconciliation is required before this job can be recovered."
                  : "The worker recorded this issue for the last attempt."}
              </Notice>
            )}
            {pending && (
              <Notice
                tone="accent"
                title={
                  j.status === "queued" ? "Audit queued" : "Audit in progress"
                }
              >
                The server has recorded {j.cursor} of 4 stage checkpoints. This
                page refreshes while the job is queued or running; unrecorded
                stages are not evidence.
              </Notice>
            )}
            <JobBody key={`trace-${j.cursor}`} base={base} run={run} job={j} />
            <IntegrationsFor key={`integrations-${j.cursor}`} base={base} />
          </>
        )}
      </Load>
    </div>
  );
}

function Controls({
  job,
  base,
  onDone,
}: {
  job: AuditJob;
  base: string;
  onDone: () => void;
}) {
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const action = ["queued", "running"].includes(job.status)
    ? "cancel"
    : ["interrupted", "timed_out", "failed"].includes(job.status)
      ? "recover"
      : null;
  if (!action)
    return (
      <span className="small muted">No control applies in this state</span>
    );
  return (
    <div className="row-actions">
      <button
        type="button"
        className={action === "cancel" ? "danger" : "primary"}
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setError(undefined);
          try {
            await post(
              `${base}/${action}`,
              undefined,
              {},
              `?expected_version=${job.version}`,
            );
            onDone();
          } catch (e) {
            setError(e as ApiError);
          } finally {
            setBusy(false);
          }
        }}
      >
        {action === "cancel" ? "Cancel job" : "Recover job"}
      </button>
      {error && (
        <span className="small outcome-error" role="alert">
          {explain(error.status, error.detail).title}:{" "}
          {explain(error.status, error.detail).body}
        </span>
      )}
    </div>
  );
}

function JobBody({
  base,
  run,
  job,
}: {
  base: string;
  run: string;
  job: AuditJob;
}) {
  const res = useResource<JobTrace>(job.cursor > 0 ? base + "/trace" : null);
  return (
    <>
      {job.status === "review_ready" && res.data && (
        <AuditOutcome job={job} trace={res.data} />
      )}
      <StageTimeline job={job} trace={res.data} />
      {!job.cursor ? (
        <Empty title="No stage checkpoints yet">
          The worker has not recorded any stage for this job.
        </Empty>
      ) : res.error?.status === 409 ? (
        <Notice tone="error" title="Checkpoint integrity failure">
          A stored stage does not match its recorded digest. The trace is
          withheld; operator reconciliation is required.
        </Notice>
      ) : (
        <Load res={res} context="the job trace" rows={6}>
          {(trace) => <TraceView trace={trace} run={run} />}
        </Load>
      )}
    </>
  );
}

function scannerResults(step?: StageBase) {
  type Side = {
    exit_code?: number;
    artifact?: { sha256?: string; issues?: unknown[] };
    origin?: string;
  };
  const scanners = step?.scanners as
    | Record<
        string,
        { base?: Side; head?: Side; status?: string; origin?: string }
      >
    | undefined;
  return Object.entries(scanners ?? {}).map(([tool, value]) => {
    const pair =
      value.base && value.head ? [value.base, value.head] : undefined;
    const status =
      value.status ??
      (pair
        ? pair.every(
            (side) =>
              side.exit_code === 0 &&
              side.artifact?.sha256 &&
              side.artifact.issues?.length === 0,
          )
          ? "complete"
          : "incomplete"
        : undefined);
    return { tool, status, origin: value.origin ?? value.head?.origin };
  });
}

function AuditOutcome({ job, trace }: { job: AuditJob; trace: JobTrace }) {
  const scanners = scannerResults(trace.collect);
  const partial = scanners.some(({ status }) => status === "incomplete");
  const observations = trace.correlate?.observations;
  const cases = Array.isArray(trace.correlate?.groups)
    ? trace.correlate.groups.length
    : undefined;
  return (
    <section className="outcome" aria-labelledby="audit-outcome-title">
      <header className="outcome-heading">
        <div className="outcome-headline">
          <span className="outcome-provider-icon">
            <Icon name="report" size={20} />
          </span>
          <div>
            <h2 id="audit-outcome-title">Audit results</h2>
            <p>
              {partial
                ? "Partial scanner coverage. Open the receipts before reviewing."
                : observations === 0
                  ? "The selected revisions returned zero scanner observations."
                  : "Inspect the scanner evidence and agent checkpoints before recording a decision."}
            </p>
          </div>
        </div>
        {job.report_id && (
          <Link className="button primary" to={runPath(job.report_id)}>
            Open fresh scanner results <Icon name="chevron" size={13} />
          </Link>
        )}
      </header>
      <dl className="outcome-metrics">
        <div>
          <dt>Scanner receipts</dt>
          <dd>{scanners.length || "—"}</dd>
        </div>
        <div>
          <dt>Observations</dt>
          <dd>{typeof observations === "number" ? observations : "—"}</dd>
        </div>
        <div>
          <dt>Review cases</dt>
          <dd>{cases ?? "—"}</dd>
        </div>
        <div>
          <dt>Agent checkpoints</dt>
          <dd>
            {job.cursor} <small>of {job.total_stages ?? STAGES.length}</small>
          </dd>
        </div>
      </dl>
      <div className="outcome-evidence">
        <div>
          <h3>Recorded scanner coverage</h3>
          {scanners.length ? (
            <ul className="outcome-scanners">
              {scanners.map(({ tool, status }) => (
                <li key={tool}>
                  <strong>{tool}</strong>
                  <State value={status} />
                </li>
              ))}
            </ul>
          ) : (
            <p className="small muted">
              No scanner receipts are attached to this job.
            </p>
          )}
        </div>
        <div>
          <h3>Inspect the agent checkpoints</h3>
          <div className="outcome-checkpoints">
            {STAGES.filter((stage) => trace[stage.key]).map((stage) => (
              <a href={`#step-${stage.key}`} key={stage.key}>
                <Icon name={STAGE_ICON[stage.key]} size={14} />
                {stage.name} <Icon name="chevron" size={12} />
              </a>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}

function StageTimeline({ job, trace }: { job: AuditJob; trace?: JobTrace }) {
  return (
    <ol className="stepper" aria-label="Agent stages in recorded order">
      {STAGES.map((s, i) => {
        const state =
          i < job.cursor
            ? "done"
            : i === job.cursor && job.status === "running"
              ? "active"
              : "pending";
        const duration = formatDuration(trace?.[s.key]?.duration_ms);
        return (
          <li key={s.key} className={"stage stage-" + state}>
            <span className="step-node" aria-hidden="true">
              {state === "done" ? (
                <Icon name="check" size={16} />
              ) : (
                <Icon name={STAGE_ICON[s.key]} size={15} />
              )}
            </span>
            <span className="step-text">
              <span className="step-role">{s.role}</span>
              <strong>{s.name}</strong>
              <span className="step-agent">{s.agent}</span>
              <span className="step-state">
                {state === "done"
                  ? duration
                    ? `Checkpoint · ${duration} measured`
                    : "Checkpoint recorded"
                  : state === "active"
                    ? "Running"
                    : "No checkpoint"}
              </span>
            </span>
          </li>
        );
      })}
    </ol>
  );
}

export function TraceView({ trace, run }: { trace: JobTrace; run: string }) {
  return (
    <div className="run-kit">
      <div className="trace-cards">
        {STAGES.map((s) => {
          const step = trace[s.key];
          if (!step) return null;
          const duration = formatDuration(step.duration_ms);
          return (
            <section
              key={s.key}
              className="trace-card"
              aria-labelledby={"step-" + s.key}
            >
              <header className="trace-head">
                <span className="trace-node" aria-hidden="true">
                  <Icon name={STAGE_ICON[s.key]} size={16} />
                </span>
                <h2 id={"step-" + s.key}>
                  <span className="step-role">{s.role}</span> {s.name}
                  <span className="trace-agent">
                    {" "}
                    · {String(step.agent || s.agent)}
                  </span>
                </h2>
                <span className="trace-time">
                  {step.started_at
                    ? formatTime(step.started_at)
                    : "Start not recorded"}
                  {duration && (
                    <span className="dur-pill">{duration} measured</span>
                  )}
                </span>
              </header>
              <div className="trace-body">
                <StepBody stage={s.key} step={step} run={run} />
                {step.telemetry && (
                  <div className="fact-row" aria-label="OpenTelemetry span">
                    <Fact label="Span" value={step.telemetry.name} />
                    <Fact
                      label="Trace ID"
                      value={<Sha value={step.telemetry.trace_id} />}
                    />
                    <Fact
                      label="Span ID"
                      value={<Sha value={step.telemetry.span_id} />}
                    />
                  </div>
                )}
              </div>
              <Json value={step} summary="Stage checkpoint JSON" />
            </section>
          );
        })}
      </div>
    </div>
  );
}

function Fact({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="fact-tile">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function CourseReceipt({ receipt }: { receipt: CourseEvidence }) {
  const totals = receipt.reflection?.totals;
  return (
    <section className="run-section" aria-label="Public course MCP receipt">
      <h3>Public course MCP receipt</h3>
      <div className="fact-row">
        <Fact label="Recorded tool" value={receipt.tool} />
        <Fact label="Status" value={humanize(receipt.status)} />
        <Fact label="Cases" value={receipt.cases} />
        <Fact label="Severity disagreements" value={receipt.disagreements} />
        <Fact label="Source unknown" value={receipt.source_unknown} />
        <Fact label="ASVS applicability unknown" value={receipt.asvs_unknown} />
        <Fact label="Model requests" value={receipt.model_requests} />
        <Fact
          label="MCP runtime"
          value={formatDuration(receipt.duration_ms) ?? "Not recorded"}
        />
      </div>
      <p>
        Public receipt <Sha value={receipt.receipt_digest} /> · Verified output{" "}
        <Sha value={receipt.output_digest} />
      </p>
      <p>
        Guest analytics: {humanize(receipt.analytics)}. The worker stores an
        aggregate receipt for this run.
      </p>
      {totals && (
        <ul>
          {Object.entries(totals).map(([version, result]) => (
            <li key={version}>
              {version}: {result.failures} failures across {result.measured}{" "}
              objective checks; {result.unjudged} unjudged.
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function StepBody({
  stage,
  step,
  run,
}: {
  stage: string;
  step: StageBase;
  run: string;
}) {
  const s = step as Record<string, any>;
  if (stage === "collect") {
    return (
      <>
        <div className="chip-row">
          {scannerResults(step).map(({ tool, status, origin }) => (
            <span
              key={tool}
              className={
                "tool-chip " + (status === "complete" ? "tc-ok" : "tc-partial")
              }
              title={humanize(origin)}
            >
              <i aria-hidden="true" />
              {tool}
              <span className="chip-state">{humanize(status)}</span>
            </span>
          ))}
        </div>
        {s.report_sha && (
          <p className="small muted">
            Bound to report digest <Mono>{shortSha(s.report_sha, 16)}</Mono>
          </p>
        )}
      </>
    );
  }
  if (stage === "correlate") {
    return (
      <>
        <div className="fact-row">
          <Fact label="Mode" value={humanize(s.mode)} />
          <Fact label="Observations" value={s.observations ?? "—"} />
          <Fact label="Cases" value={(s.groups || []).length} />
        </div>
        {s.observations === 0 && (
          <div className="zero-result-summary compact-zero" role="status">
            <span className="zero-result-mark" aria-hidden="true">
              0
            </span>
            <div>
              <strong>
                No observations were returned for this recorded input.
              </strong>
              <p>
                A measured zero is not a pass and does not establish
                repository-wide coverage.
              </p>
            </div>
          </div>
        )}
        <ul className="group-list">
          {(s.groups || []).map((g: any) => (
            <li key={g.id}>
              <Link className="mono" to={roomPath(run, g.id)}>
                {g.id.slice(0, 10)}
              </Link>
              <span className="group-rel">{humanize(g.relation)}</span>
              <span className="chip-row">
                {g.evidence.map((e: any, i: number) => (
                  <span key={i} className="tool-chip">
                    {e.tool}
                  </span>
                ))}
              </span>
            </li>
          ))}
        </ul>
      </>
    );
  }
  if (stage === "investigate") {
    return (
      <>
        <div className="fact-row">
          <Fact
            label="Reflection"
            value={<State value={s.reflection?.status} />}
          />
          <Fact
            label="Native tools"
            value={<State value={s.native_tools?.status} />}
          />
          <Fact
            label="Model requests"
            value={String(s.model_requests ?? "Not recorded")}
          />
        </div>
        {step.course && <CourseReceipt receipt={step.course} />}
        <div className="table-wrap flush">
          <table className="grid compact">
            <thead>
              <tr>
                <th scope="col">Case</th>
                <th scope="col">Scanner priority</th>
                <th scope="col">Levels disagree</th>
                <th scope="col">Source tool</th>
                <th scope="col">Source status</th>
              </tr>
            </thead>
            <tbody>
              {(s.assessments || []).map((a: any) => (
                <tr key={a.id}>
                  <td>
                    <Link className="mono" to={roomPath(run, a.id)}>
                      {a.id.slice(0, 10)}
                    </Link>
                  </td>
                  <td>{humanize(a.scanner_priority)}</td>
                  <td>
                    {a.disagreement ? (
                      <Badge tone="warn">Yes: {a.levels.join(" / ")}</Badge>
                    ) : (
                      "No"
                    )}
                  </td>
                  <td className="mono small">
                    {a.tool || <span className="muted">None routed</span>}
                  </td>
                  <td>
                    <State value={a.source_status} note />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </>
    );
  }
  if (stage === "report") {
    return (
      <>
        <div className="fact-row">
          <Fact
            label="Cases for human review"
            value={String(s.human_review_cases ?? "—")}
          />
          <Fact
            label="Automatic decisions"
            value={String(s.automatic_decisions ?? "—")}
          />
          <Fact label="ASVS mappings" value={String((s.mapped || []).length)} />
          <Fact
            label="Model proposal"
            value={s.model_proposal ? "Recorded" : "None"}
          />
        </div>
        {s.review_required && (
          <p className="small muted">
            Every case still requires a human decision.
          </p>
        )}
      </>
    );
  }
  return null;
}

function IntegrationsFor({ base }: { base: string }) {
  const res = useResource<JobIntegrations>(base + "/integrations");
  return (
    <section className="ov-card run-section" aria-labelledby="tools-h">
      <header className="ov-head">
        <h2 id="tools-h">Tools in this job</h2>
        <span className="small muted">Recorded per job, not live health</span>
      </header>
      {res.error?.status === 409 ? (
        <Notice tone="error" title="Checkpoint integrity failure">
          Tool status is withheld because the audit checkpoint does not match
          the report.
        </Notice>
      ) : (
        <Load res={res} context="job tool status">
          {(d) => <IntegrationTable data={d} />}
        </Load>
      )}
    </section>
  );
}

const KIND_ICON: Record<string, IconName> = {
  scanner: "scan",
  restricted_scanner: "lock",
  companion: "layers",
  external: "plug",
};

export function IntegrationTable({ data }: { data: JobIntegrations }) {
  const rows = [...data.scanners, ...data.companions, ...data.external];
  return (
    <div className="run-kit">
      <div className="table-wrap flush integration-table">
        <table className="grid">
          <thead>
            <tr>
              <th scope="col">Tool</th>
              <th scope="col">Kind</th>
              <th scope="col">Status in this job</th>
              <th scope="col">Recorded output</th>
              <th scope="col">Meaning</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.kind + r.tool}>
                <th scope="row">
                  <span className="tool-cell">
                    <span
                      className={"kind-icon kind-" + r.kind}
                      aria-hidden="true"
                    >
                      <Icon name={KIND_ICON[r.kind] || "plug"} size={14} />
                    </span>
                    <span className="mono">{r.tool}</span>
                  </span>
                </th>
                <td>
                  <span className="kind-pill">{humanize(r.kind)}</span>
                </td>
                <td>
                  <State value={r.status} />
                </td>
                <td className="small">
                  {[
                    r.observations !== undefined &&
                      `${r.observations} observations`,
                    r.components !== undefined && `${r.components} components`,
                    r.decision && `policy ${r.decision}`,
                  ]
                    .filter(Boolean)
                    .join(" · ") || <span className="muted">None</span>}
                </td>
                <td className="small muted">{STATE_NOTES[r.status] || ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="small muted integration-foot">
        Revision <Mono>{shortSha(data.revision, 12)}</Mono> · review required:{" "}
        {data.review_required ? "yes" : "no"} · production approved:{" "}
        {data.production_approved ? "yes" : "no"}
      </p>
    </div>
  );
}
