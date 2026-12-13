import { Link } from "react-router-dom";
import { useResource, type Resource } from "../lib/api";
import { formatTime, humanize, shortSha } from "../lib/format";
import { enc, jobPath, roomPath } from "../lib/query";
import type {
  AuditJob,
  ExecutionReceipt,
  JobTrace,
  Paged,
  SignedReceipt,
  ToolInventory,
  Workspace,
} from "../lib/types";
import { useTitle } from "../Shell";
import { Icon } from "../ui/icons";
import { Empty, Json, Load, PageHeader, Sha } from "../ui/kit";
import { Card, IconChip, Pill, RunPicker, useRunParam } from "../ui/RunPicker";
import { LaunchJob, STAGES, TraceView, useAuditJobs } from "./Job";

type EvidenceClass = "validated" | "pipeline" | "implemented" | "pending";
const CLASSES: { key: EvidenceClass; label: string; tone: string }[] = [
  { key: "validated", label: "Validated", tone: "accent" },
  { key: "pipeline", label: "In PR pipeline", tone: "neutral" },
  { key: "implemented", label: "Implemented", tone: "muted" },
  { key: "pending", label: "Pending acceptance", tone: "warn" },
];

/** Map inventory states to coarse evidence classes without upgrading any claim. */
function evidenceClass(status: string): EvidenceClass {
  if (status.includes("pending")) return "pending";
  if (status.includes("validated")) return "validated";
  if (status === "existing_pr_pipeline") return "pipeline";
  return "implemented";
}

const VISIBLE_TOOLS = 6;

function countClasses(tools: ToolInventory["tools"]) {
  return Object.fromEntries(
    CLASSES.map((c) => [
      c.key,
      tools.filter((t) => evidenceClass(t.status) === c.key).length,
    ]),
  ) as Record<EvidenceClass, number>;
}

export function Agents() {
  useTitle("Agent Studio");
  const inv = useResource<ToolInventory>("/api/agents/tools");
  const picker = useRunParam();
  const ws = useResource<Workspace>(
    picker.run ? `/api/workspace/${enc(picker.run)}` : null,
  );
  const jobs = useAuditJobs(picker.run || null);
  return (
    <div className="page an-page">
      <PageHeader
        eyebrow="Analysis"
        title="Agent Studio"
        description="Choose a published scan, confirm the profile this deployment admits, then follow its recorded stages and evidence. Availability labels describe capability—not execution."
      />
      <ol className="agent-flow-guide" aria-label="Agent review workflow">
        <li>
          <span>1</span>
          <strong>Select a saved scan</strong>
        </li>
        <li>
          <span>2</span>
          <strong>Check eligible profile</strong>
        </li>
        <li>
          <span>3</span>
          <strong>Run offline stages</strong>
        </li>
        <li>
          <span>4</span>
          <strong>Inspect receipts</strong>
        </li>
      </ol>
      <Card
        title="Select a scan"
        id="select-agent-scan"
        aside={<RunPicker picker={picker} />}
      >
        {picker.run && (
          <Load res={ws} context="the selected scan" rows={2}>
            {(scan) =>
              scan.can_review ? (
                <div className="run-kit">
                  <LaunchJob
                    key={picker.run}
                    run={picker.run}
                    ws={scan}
                    jobs={jobs}
                  />
                </div>
              ) : (
                <p className="an-sub">
                  You can open the receipts below. A reviewer can start an
                  audit.
                </p>
              )
            }
          </Load>
        )}
      </Card>
      <h2>Tool inventory</h2>
      <p className="an-sub">
        Live execution appears in the selected audit’s trace. Inventory entries
        describe prior acceptance or implementation.
      </p>
      <Load res={inv} context="the role tool inventory" rows={6}>
        {(d) => {
          const all = countClasses(d.tools);
          return (
            <>
              <div className="an-kpis">
                <InfoKpi
                  tone="violet"
                  icon="agent"
                  value={d.tools.length}
                  label="Tools in the inventory"
                  hint="Across four roles"
                />
                <InfoKpi
                  tone="teal"
                  icon="check"
                  value={all.validated}
                  label="Validated"
                  hint="In a recorded acceptance"
                />
                <InfoKpi
                  tone="amber"
                  icon="clock"
                  value={all.pending}
                  label="Pending acceptance"
                  hint="Implemented, not yet accepted"
                />
                <InfoKpi
                  tone="error"
                  icon="lock"
                  value={d.model_required ? "Yes" : "No"}
                  label="Model required"
                  hint={`Dispatch: ${humanize(d.dispatch)}`}
                />
              </div>
              <ol className="flow" aria-label="Agent roles in recorded order">
                {STAGES.map((s) => {
                  const tools = d.tools.filter((t) => t.role === s.role);
                  const c = countClasses(tools);
                  const row = (t: (typeof tools)[number]) => {
                    const cls = CLASSES.find(
                      (x) => x.key === evidenceClass(t.status),
                    )!;
                    return (
                      <li key={t.id} title={humanize(t.status)}>
                        <code>{t.id}</code>
                        <Pill tone={cls.tone} label={cls.label} />
                      </li>
                    );
                  };
                  return (
                    <li
                      key={s.role}
                      className="flow-step"
                      aria-labelledby={"role-" + s.role}
                    >
                      <div className="flow-head">
                        <span className="flow-node" aria-hidden="true">
                          {s.role}
                        </span>
                        <span className="flow-title">
                          <strong id={"role-" + s.role}>
                            {s.role} {s.name}
                          </strong>
                          <small>
                            {s.agent} · {tools.length} tools
                          </small>
                        </span>
                      </div>
                      <p className="flow-what">{s.what}</p>
                      <div className="ev-meter" aria-hidden="true">
                        {CLASSES.map((x) =>
                          c[x.key] ? (
                            <span
                              key={x.key}
                              className={"m-" + x.key}
                              style={{
                                width: `${(100 * c[x.key]) / (tools.length || 1)}%`,
                              }}
                            />
                          ) : null,
                        )}
                      </div>
                      <ul className="ev-legend">
                        {CLASSES.filter((x) => c[x.key]).map((x) => (
                          <li key={x.key}>
                            <i className={"m-" + x.key} aria-hidden="true" />
                            {x.label} <b>{c[x.key]}</b>
                          </li>
                        ))}
                      </ul>
                      <ul className="tools">
                        {tools.slice(0, VISIBLE_TOOLS).map(row)}
                      </ul>
                      {tools.length > VISIBLE_TOOLS && (
                        <details className="flow-more">
                          <summary>
                            Show {tools.length - VISIBLE_TOOLS} more tools
                          </summary>
                          <ul className="tools">
                            {tools.slice(VISIBLE_TOOLS).map(row)}
                          </ul>
                        </details>
                      )}
                    </li>
                  );
                })}
              </ol>
              <div className="inv-foot">
                <Pill tone="muted" label={`Inventory ${d.schema}`} />
                <Pill
                  tone="muted"
                  label="Availability is not execution evidence"
                />
              </div>
            </>
          );
        }}
      </Load>
      {picker.run && (
        <Card title="Receipts for the selected scan" id="receipts-h">
          <RunAgentReceipts run={picker.run} jobs={jobs} />
        </Card>
      )}
      <Card title="Course runtime" id="course-runtime">
        <p className="an-sub">
          The pinned public profile runs MCP offline when the server admits the
          receipt. Recorded tool evidence appears in the investigation
          checkpoint of the corresponding audit job.
        </p>
        <p className="an-sub">
          Guest analytics was accepted in the separate R7 sandbox. It is
          unavailable on this deployment while the pinned guest image is absent.
        </p>
      </Card>
    </div>
  );
}

function InfoKpi({
  tone,
  icon,
  value,
  label,
  hint,
}: {
  tone: string;
  icon: "agent" | "check" | "clock" | "lock";
  value: number | string;
  label: string;
  hint: string;
}) {
  return (
    <div className={"kpi kpi-" + tone}>
      <span className="kpi-icon" aria-hidden="true">
        <Icon name={icon} size={18} />
      </span>
      <span className="kpi-body">
        <span className="kpi-value">{value}</span>
        <span className="kpi-label">{label}</span>
        <span className="kpi-hint">{hint}</span>
      </span>
    </div>
  );
}

export function RunAgentReceipts({
  run,
  jobs: sharedJobs,
}: {
  run: string;
  jobs?: Resource<AuditJob[]>;
}) {
  const base = `/api/workspace/${enc(run)}`;
  const ownJobs = useAuditJobs(sharedJobs ? null : run);
  const jobs = sharedJobs ?? ownJobs;
  const latest = jobs.data?.find((j) => j.cursor > 0);
  const trace = useResource<JobTrace>(
    latest ? `${base}/audit-jobs/${enc(latest.id)}/trace` : null,
  );
  const executions = useResource<ExecutionReceipt[]>(
    base + "/executions?history=true",
  );
  const hosted = useResource<SignedReceipt[]>(base + "/hosted-claims?limit=25");
  const delegations = useResource<SignedReceipt[]>(
    base + "/delegations?limit=25",
  );
  const products = useResource<Paged<Record<string, unknown>>>(
    base + "/product-reviews?limit=10",
  );
  return (
    <div className="stack">
      <section aria-labelledby="trace-h">
        <header className="ov-head">
          <h2 id="trace-h">Latest audit job trace</h2>
          {latest && (
            <Link to={jobPath(run, latest.id)}>
              Open job {latest.id.slice(0, 8)}
            </Link>
          )}
        </header>
        <Load res={jobs} context="audit jobs" rows={2}>
          {() =>
            latest ? (
              <Load res={trace} context="the job trace" rows={4}>
                {(t) => <TraceView trace={t} run={run} />}
              </Load>
            ) : (
              <Empty title="No recorded audit job stages for this scan" />
            )
          }
        </Load>
      </section>
      <section aria-labelledby="exec-h">
        <header className="ov-head">
          <h2 id="exec-h">Deterministic engine executions</h2>
          <span className="small muted">Publisher receipts</span>
        </header>
        <Load res={executions} context="execution receipts" rows={2}>
          {(rows) =>
            rows.length ? (
              <div className="stack">
                {rows.map((r) => (
                  <article key={r.id + r.version} className="exec-card">
                    <div className="panel-head">
                      <h3 className="mono">
                        {r.id} · v{r.version}
                      </h3>
                      <span className="small muted">
                        {humanize(String(r.result.mode))} · {r.publisher} ·{" "}
                        {formatTime(r.recorded_at)}
                      </span>
                    </div>
                    <ul className="plain small">
                      {r.associations.map((a) => (
                        <li key={a.case_id}>
                          <Link to={roomPath(run, a.case_id)}>
                            {a.case_id.slice(0, 10)}
                          </Link>{" "}
                          · {humanize(a.relationship)}{" "}
                          {a.claim_subject && (
                            <Pill tone="accent" label="Claim subject bound" />
                          )}
                        </li>
                      ))}
                      {!r.associations.length && (
                        <li className="muted">
                          No exact observation identity matched a case.
                        </li>
                      )}
                    </ul>
                    {["A1", "A2", "A3", "A4"].map((k) => (
                      <Json
                        key={k}
                        value={r.result[k]}
                        summary={`${k} output`}
                      />
                    ))}
                    <p className="small muted">
                      Digest <Sha value={r.digest} />
                    </p>
                  </article>
                ))}
              </div>
            ) : (
              <Empty title="No engine execution published for this scan" />
            )
          }
        </Load>
      </section>
      <div className="an-grid">
        <section className="an-span-6" aria-labelledby="hosted-h">
          <header className="ov-head">
            <h2 id="hosted-h">Hosted A3 claim receipts</h2>
            <IconChip name="lock" tint="amber" />
          </header>
          <Receipts
            res={hosted}
            empty="No hosted claim receipts. Hosted inference is opt-in and none was recorded."
          />
        </section>
        <section className="an-span-6" aria-labelledby="deleg-h">
          <header className="ov-head">
            <h2 id="deleg-h">Delegation receipts</h2>
            <IconChip name="layers" tint="blue" />
          </header>
          <Receipts
            res={delegations}
            empty="No delegation receipts recorded."
          />
        </section>
      </div>
      <section aria-labelledby="product-h">
        <header className="ov-head">
          <h2 id="product-h">Product review receipts</h2>
          <span className="small muted">
            Metadata only; restricted cases are redacted by the server
          </span>
        </header>
        <Load res={products} context="product review receipts" rows={2}>
          {(p) =>
            p.items.length ? (
              <ul className="receipt-list">
                {p.items.map((r, i) => (
                  <li key={i}>
                    <Json
                      value={r}
                      summary={`Receipt ${String(r.publisher || "")} · ${formatTime(r.recorded_at as string)}`}
                    />
                  </li>
                ))}
              </ul>
            ) : (
              <Empty title="No product review receipts published" />
            )
          }
        </Load>
      </section>
    </div>
  );
}

function Receipts({
  res,
  empty,
}: {
  res: Resource<SignedReceipt[]>;
  empty: string;
}) {
  return (
    <Load res={res} context="receipts" rows={2}>
      {(rows) =>
        rows.length ? (
          <ul className="receipt-list">
            {rows.map((r) => (
              <li key={r.digest}>
                <Json
                  value={r.receipt}
                  summary={`${shortSha(r.digest, 10)} · ${r.publisher} · ${formatTime(r.recorded_at)}`}
                />
              </li>
            ))}
          </ul>
        ) : (
          <Empty title={empty} />
        )
      }
    </Load>
  );
}
