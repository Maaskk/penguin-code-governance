import { Link } from "react-router-dom";
import { useResource } from "../lib/api";
import { formatTime, humanize, shortSha, STATE_NOTES } from "../lib/format";
import { enc, jobPath, roomPath, runPath } from "../lib/query";
import type {
  AuditJob,
  IntegrationRow,
  JobIntegrations,
  Workspace,
} from "../lib/types";
import { useTitle } from "../Shell";
import { Icon, type IconName } from "../ui/icons";
import { Empty, KV, Load, Mono, Notice, PageHeader, Sha } from "../ui/kit";
import {
  Avatar,
  Card,
  IconChip,
  Illustration,
  Pill,
  RunPicker,
  Soon,
  useRunParam,
} from "../ui/RunPicker";
import { IntegrationTable } from "./Job";
import { Compliance } from "./Run";

/** Latest job with recorded stages for a run, if any. */
function useLatestJob(run: string) {
  const jobs = useResource<AuditJob[]>(
    run ? `/api/workspace/${enc(run)}/audit-jobs` : null,
  );
  const job = jobs.data?.find((j) => j.cursor > 0);
  const integrations = useResource<JobIntegrations>(
    job
      ? `/api/workspace/${enc(run)}/audit-jobs/${enc(job.id)}/integrations`
      : null,
  );
  return { jobs, job, integrations };
}

function Stat({
  tone,
  icon,
  value,
  label,
  hint,
}: {
  tone: string;
  icon: IconName;
  value: number | string;
  label: string;
  hint?: string;
}) {
  return (
    <div className={"kpi kpi-" + tone}>
      <span className="kpi-icon" aria-hidden="true">
        <Icon name={icon} size={18} />
      </span>
      <span className="kpi-body">
        <span className="kpi-value">{value}</span>
        <span className="kpi-label">{label}</span>
        {hint && <span className="kpi-hint">{hint}</span>}
      </span>
    </div>
  );
}

export function Reports() {
  useTitle("Reports & ASVS");
  const picker = useRunParam();
  const ws = useResource<Workspace>(
    picker.run ? `/api/workspace/${enc(picker.run)}` : null,
  );
  return (
    <div className="page an-page">
      <PageHeader
        eyebrow="Governance"
        title="Reports & ASVS"
        description="Export the current report and review requirement mappings. Machine assessments and human decisions are reported separately."
        actions={<RunPicker picker={picker} />}
      />
      {picker.run && (
        <Load res={ws} context="this scan" rows={6}>
          {(w) => {
            const decided = w.investigations.filter((i) => i.decision);
            const by = (s: string) =>
              decided.filter((i) => i.decision!.status === s).length;
            const mapped = w.investigations.filter(
              (i) => i.asvs_assessment || i.asvs_topic,
            ).length;
            const run = picker.run;
            return (
              <>
                <div className="an-kpis">
                  <Stat
                    tone="teal"
                    icon="check"
                    value={`${decided.length}/${w.investigations.length}`}
                    label="Cases with a human decision"
                    hint="Everything else is pending review"
                  />
                  <Stat
                    tone="error"
                    icon="alert"
                    value={by("confirmed")}
                    label="Confirmed"
                    hint="By a named reviewer"
                  />
                  <Stat
                    tone="amber"
                    icon="clock"
                    value={by("deferred")}
                    label="Deferred"
                    hint={`${by("dismissed")} dismissed`}
                  />
                  <Stat
                    tone="violet"
                    icon="policy"
                    value={mapped}
                    label="ASVS mappings"
                    hint="Machine proposals"
                  />
                </div>
                <Card title="Export this scan" id="export-h">
                  <div className="export-tiles">
                    <a
                      className="export-tile"
                      href={`/report.md?run=${enc(run)}`}
                      download={`report-${run.slice(0, 8)}.md`}
                    >
                      <IconChip name="report" />
                      <span>
                        <strong>Markdown report</strong>
                        <small>Readable summary for reviewers</small>
                      </span>
                    </a>
                    <a
                      className="export-tile"
                      href={`/report.sarif?run=${enc(run)}`}
                      download={`report-${run.slice(0, 8)}.sarif`}
                    >
                      <IconChip name="file" tint="blue" />
                      <span>
                        <strong>SARIF 2.1.0</strong>
                        <small>For code-scanning tools</small>
                      </span>
                    </a>
                    <a
                      className="export-tile"
                      href={`/?run=${enc(run)}`}
                      target="_blank"
                      rel="noreferrer noopener"
                    >
                      <IconChip name="external" tint="teal" />
                      <span>
                        <strong>Original report</strong>
                        <small>Read-only classic rendering</small>
                      </span>
                    </a>
                  </div>
                  <p className="an-sub" style={{ marginTop: 12 }}>
                    Generated by the server from{" "}
                    <Link to={runPath(run)}>{w.repo}</Link> @{" "}
                    {shortSha(w.commit)} at download time through the authorized
                    export routes.
                  </p>
                </Card>
                <Card
                  title="Human decisions"
                  id="decisions-h"
                  aside={
                    <span className="an-count">
                      <b>{decided.length}</b> of {w.investigations.length} cases
                      decided
                    </span>
                  }
                >
                  {decided.length ? (
                    <div className="table-wrap">
                      <table className="grid">
                        <thead>
                          <tr>
                            <th scope="col">Case</th>
                            <th scope="col">Decision</th>
                            <th scope="col">Priority</th>
                            <th scope="col">Reviewer</th>
                            <th scope="col">Recorded</th>
                          </tr>
                        </thead>
                        <tbody>
                          {decided.map((i) => (
                            <tr key={i.id}>
                              <td className="cell-title">
                                <Link to={roomPath(run, i.id)}>{i.title}</Link>
                              </td>
                              <td>
                                <Pill value={i.decision!.status} />
                              </td>
                              <td>{humanize(i.decision!.priority)}</td>
                              <td>
                                <span className="rb-name">
                                  <Avatar text={i.decision!.reviewer || "?"} />
                                  {i.decision!.reviewer}
                                </span>
                              </td>
                              <td className="small">
                                {formatTime(i.decision!.recorded_at)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <Illustration
                      icon="check"
                      title="No human decisions recorded for this scan"
                    >
                      Every case remains pending review; nothing is reported as
                      confirmed.
                    </Illustration>
                  )}
                </Card>
                <Card title="ASVS requirement mappings" id="asvs-h">
                  <Compliance run={run} ws={w} />
                </Card>
              </>
            );
          }}
        </Load>
      )}
    </div>
  );
}

const KIND_LOOK: Record<
  string,
  {
    title: string;
    icon: IconName;
    tint: "" | "blue" | "amber" | "teal" | "red";
    note: string;
  }
> = {
  scanner: {
    title: "Scanners",
    icon: "scan",
    tint: "",
    note: "Read from this job's admitted artifacts",
  },
  companion: {
    title: "Companion tools",
    icon: "layers",
    tint: "blue",
    note: "Requested per job, otherwise not run",
  },
  external: {
    title: "External systems",
    icon: "plug",
    tint: "amber",
    note: "Operator-controlled; no live connection here",
  },
};

function KindCards({ data }: { data: JobIntegrations }) {
  const groups: [string, IntegrationRow[]][] = [
    ["scanner", [...data.scanners]],
    ["companion", data.companions],
    ["external", data.external],
  ];
  return (
    <div className="kind-cards">
      {groups.map(([kind, rows]) => {
        const look = KIND_LOOK[kind];
        return (
          <article key={kind} className="kind-card">
            <div className="kind-head">
              <IconChip name={look.icon} tint={look.tint} />
              <span>
                <strong>{look.title}</strong>
                <small>{look.note}</small>
              </span>
            </div>
            <ul className="tool-tiles">
              {rows.map((r) => (
                <li key={r.kind + r.tool}>
                  <code>{r.tool}</code>
                  <Pill value={r.status} />
                </li>
              ))}
            </ul>
          </article>
        );
      })}
    </div>
  );
}

export function Integrations() {
  useTitle("Integrations");
  const picker = useRunParam();
  const { jobs, job, integrations } = useLatestJob(picker.run);
  return (
    <div className="page an-page">
      <PageHeader
        eyebrow="Governance"
        title="Integrations"
        description="What each scanner, companion and external system actually did for a specific audit job. Acceptance in a separate fixture profile is shown as such, never as a live connection."
        actions={<RunPicker picker={picker} />}
      />
      <div className="legend-pills" aria-label="Status legend">
        <span>
          <Pill value="complete" /> recorded for this job
        </span>
        <span>
          <Pill value="operator_profile_only" /> isolated operator fixture only
        </span>
        <span>
          <Pill value="not_requested" /> not requested by this job
        </span>
        <span>
          <Pill value="interface_unspecified" /> blocked: no interface
        </span>
      </div>
      {picker.run && (
        <Load res={jobs} context="audit jobs" rows={4}>
          {() =>
            job ? (
              integrations.error?.status === 409 ? (
                <Notice tone="error" title="Checkpoint integrity failure">
                  Status withheld until an operator reconciles the job.
                </Notice>
              ) : (
                <Load res={integrations} context="tool status" rows={6}>
                  {(d) => (
                    <>
                      <KindCards data={d} />
                      <Card
                        title="Recorded status for the latest job"
                        id="integ-h"
                        aside={
                          <Link to={jobPath(picker.run, job.id)}>
                            Job {job.id.slice(0, 8)}
                          </Link>
                        }
                      >
                        <IntegrationTable data={d} />
                      </Card>
                    </>
                  )}
                </Load>
              )
            ) : (
              <div className="ov-card">
                <Illustration
                  icon="plug"
                  title="No audit job with recorded stages for this scan"
                >
                  Per-job tool status is only recorded by audit jobs.{" "}
                  <Link to={runPath(picker.run, "jobs")}>
                    Start or inspect jobs
                  </Link>
                  .
                </Illustration>
              </div>
            )
          }
        </Load>
      )}
      <Soon icon="lock" title="Not connected from this interface">
        DefectDojo and Dependency-Track deliveries are operator-controlled. This
        workspace performs no external writes and shows no external link unless
        a job records an authorized receipt. ScopeForge has no specified
        interface and remains blocked.
      </Soon>
    </div>
  );
}

export function Policy() {
  useTitle("Release & policy");
  const picker = useRunParam();
  const { job, integrations } = useLatestJob(picker.run);
  const ws = useResource<Workspace>(
    picker.run ? `/api/workspace/${enc(picker.run)}` : null,
  );
  const conftest = integrations.data?.companions.find(
    (c) => c.tool === "conftest",
  );
  const cosign = integrations.data?.external.find(
    (c) => c.tool === "cosign-in-toto",
  );
  return (
    <div className="page an-page">
      <PageHeader
        eyebrow="Governance"
        title="Release & policy"
        description="Policy outcome, provenance and release state exactly as recorded. Nothing here approves a release."
        actions={<RunPicker picker={picker} />}
      />
      <div className="an-grid">
        <section className="status-card an-span-4" aria-labelledby="pol-h">
          <IconChip name="policy" large />
          <h2 id="pol-h">Policy evaluation</h2>
          {conftest?.decision ? (
            <>
              <span className="status-big">
                <Pill value={conftest.decision} />
              </span>
              <p className="small muted">
                OPA/Conftest decision recorded for job {job?.id.slice(0, 8)}.
              </p>
            </>
          ) : (
            <Empty title="No policy evaluation recorded">
              {conftest
                ? `Conftest status for the latest job: ${humanize(conftest.status)}.`
                : "No audit job has recorded companion tools for this scan."}{" "}
              This is not an allow.
            </Empty>
          )}
        </section>
        <section className="status-card an-span-4" aria-labelledby="prov-h">
          <IconChip name="lock" tint="blue" large />
          <h2 id="prov-h">Provenance</h2>
          <KV
            items={[
              ["Revision", ws.data ? <Sha value={ws.data.commit} /> : "—"],
              [
                "Report digest",
                job ? (
                  <Sha value={job.source_sha} n={10} />
                ) : (
                  <span className="muted">No job</span>
                ),
              ],
              [
                "Signature verification",
                cosign ? (
                  <Pill value={cosign.status} />
                ) : (
                  <span className="muted">Not recorded</span>
                ),
              ],
            ]}
          />
          {cosign && (
            <p className="small muted">{STATE_NOTES[cosign.status]}</p>
          )}
        </section>
        <section className="status-card an-span-4" aria-labelledby="rel-h">
          <IconChip name="layers" tint="amber" large />
          <h2 id="rel-h">Release state</h2>
          <KV
            items={[
              [
                "Production approved",
                <Pill
                  tone="muted"
                  label={integrations.data?.production_approved ? "Yes" : "No"}
                />,
              ],
              [
                "Latest pipeline",
                ws.data?.pipeline ? (
                  <Pill value={ws.data.pipeline.conclusion} />
                ) : (
                  <span className="muted">No receipt</span>
                ),
              ],
              ["Human review required", "Yes, for every case"],
            ]}
          />
        </section>
      </div>
      <Soon
        icon="policy"
        title="Release evaluation records"
        contract="GET /api/workspace/{run}/release-evaluations (release-evaluation.v1)"
      >
        A release record would bind an immutable artifact digest, revision,
        environment, policy version and mode (advisory or enforced) to an
        authoritative evaluation. Until a producer publishes it, this view shows
        policy as unavailable. Policy exceptions and their approval workflow are
        likewise not offered.
      </Soon>
    </div>
  );
}

interface ArchivedCohort {
  cohort: string;
  revision: string;
  evidence_path: string;
  evidence_sha256: string;
  files: number;
  methods: { name: string; tp: number; fp: number; fn: number; tn: number }[];
}

export function Research() {
  useTitle("Research");
  const cohort = useResource<ArchivedCohort>("/api/workspace/research/cohorts");
  return (
    <div className="page an-page">
      <PageHeader
        eyebrow="Analysis"
        title="Research lab"
        description="Retrospective results from the public development cohort."
      />
      <Card title="Archived evaluation" id="archived-evaluation">
        <Load res={cohort} context="the archived public cohort">
          {(data) => (
            <>
              <p>
                {data.cohort} · {data.files} files ·{" "}
                <Sha value={data.revision} />
              </p>
              <div className="table-wrap">
                <table className="grid compact">
                  <thead>
                    <tr>
                      <th scope="col">Method</th>
                      <th scope="col">TP</th>
                      <th scope="col">FP</th>
                      <th scope="col">FN</th>
                      <th scope="col">TN</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.methods.map((m) => (
                      <tr key={m.name}>
                        <th scope="row">{m.name}</th>
                        <td>{m.tp}</td>
                        <td>{m.fp}</td>
                        <td>{m.fn}</td>
                        <td>{m.tn}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="an-sub">
                <Mono>{data.evidence_path}</Mono> ·{" "}
                <Sha value={data.evidence_sha256} />
              </p>
              <Notice title="Development evidence">
                Independent holdout results and human review timings have not
                been published.
              </Notice>
            </>
          )}
        </Load>
      </Card>
    </div>
  );
}
