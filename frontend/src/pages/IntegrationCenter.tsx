import { Fragment, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { useIdentity } from "../lib/api";
import { useContract } from "../lib/operationApi";
import { relativeTime } from "../lib/format";
import {
  CATEGORIES,
  filterTools,
  toolById,
  type Tool,
  type ToolOp,
} from "../lib/tools";
import { NotFound, useTitle } from "../Shell";
import { Empty, KV, PageHeader, Section, Tabs } from "../ui/kit";
import { Icon } from "../ui/icons";
import { Contract, StatusPill } from "../ui/ops";
import { jobPath, runPath } from "../lib/query";
import { Integrations as JobIntegrations } from "./Governance";
import { HostedModels } from "./HostedModels";
import {
  Publication,
  ServiceHistory,
  type ServiceConnection,
} from "./ServiceOperations";

interface ToolStatus {
  availability: string;
  version: string | null;
  configured: boolean;
  eligible: boolean;
  last_check: string | null;
  reason: string | null;
  allowed_actions: string[];
  run?: string;
  execution?: string;
  hosted?: {
    run: string;
    summary: string;
  };
}
interface OpRow {
  id: string;
  run: string;
  op: string;
  state: string;
  scope: string;
  started: string;
  finished: string | null;
  receipt: string | null;
}

const toolPath = (id: string) =>
  "/integrations/tools/" + encodeURIComponent(id);

/** /integrations — keeps the legacy job-result view for ?run= bookmarks. */
export function IntegrationCenter() {
  const [params, setParams] = useSearchParams();
  if (params.has("run") || params.get("view") === "job")
    return <JobIntegrations />;
  return <Catalog params={params} setParams={setParams} />;
}

function Catalog({
  params,
  setParams,
}: {
  params: URLSearchParams;
  setParams: (p: URLSearchParams) => void;
}) {
  useTitle("Integrations");
  const q = params.get("q") || "";
  const category = params.get("category") || "";
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    v ? p.set(k, v) : p.delete(k);
    setParams(p);
  };
  const tools = filterTools(q, category);
  const status = useContract<Record<string, ToolStatus>>("tools.status");
  const hostedRuns = useContract<{ configured: boolean }>("hosted.runs");
  return (
    <div className="page page-wide">
      <PageHeader
        eyebrow="Governance"
        title="Integrations"
        description="Check runtime readiness, open supported actions and inspect saved results."
        actions={
          <>
            {hostedRuns.data && (
              <Link className="button primary" to="/integrations/hosted-runs">
                Run public tools
              </Link>
            )}
            <Link className="button" to="/integrations?view=job">
              Per-job results
            </Link>
          </>
        }
      />
      <div className="availability-brief" role="note">
        <strong>Current deployment scope</strong>
        <p>
          Open a tool to see which actions your account can perform, what has
          already run, and what is required to use it.
        </p>
      </div>
      <div className="ic-toolbar" role="search">
        <label className="search-field">
          <span className="sr-only">Search tools</span>
          <input
            data-page-search
            value={q}
            onChange={(e) => set("q", e.target.value)}
            placeholder="Search tools  /"
          />
        </label>
        <div className="seg" role="group" aria-label="Category">
          <button
            type="button"
            aria-pressed={!category}
            onClick={() => set("category", "")}
          >
            All
          </button>
          {CATEGORIES.map((c) => (
            <button
              key={c}
              type="button"
              aria-pressed={category === c}
              onClick={() => set("category", c)}
            >
              {c}
            </button>
          ))}
        </div>
      </div>
      {!tools.length && (
        <Empty title="No tool matches">
          Clear the search or category filter.
        </Empty>
      )}
      {CATEGORIES.filter((c) => tools.some((t) => t.category === c)).map(
        (c) => (
          <section key={c} className="ic-group" aria-labelledby={"cat-" + c}>
            <h2 id={"cat-" + c} className="ic-group-h">
              {c}{" "}
              <span className="muted small">
                {tools.filter((t) => t.category === c).length}
              </span>
            </h2>
            <div className="ic-table" role="table" aria-label={c}>
              <div className="ic-row ic-head" role="row">
                <span role="columnheader">Tool</span>
                <span role="columnheader">Readiness</span>
                <span role="columnheader">Operator status</span>
                <span role="columnheader">
                  <span className="sr-only">Open</span>
                </span>
              </div>
              {tools
                .filter((t) => t.category === c)
                .map((t) => (
                  <ToolRow
                    key={t.id}
                    tool={t}
                    status={status.data?.[t.id]}
                    loading={!status.data && !status.error}
                    failed={!!status.error}
                  />
                ))}
            </div>
          </section>
        ),
      )}
    </div>
  );
}

function ToolRow({
  tool,
  status,
  loading,
  failed,
}: {
  tool: Tool;
  status?: ToolStatus;
  loading: boolean;
  failed: boolean;
}) {
  return (
    <Link to={toolPath(tool.id)} className="ic-row" role="row">
      <span role="cell" className="ic-name">
        <span className="tool-glyph" aria-hidden="true">
          {tool.name.slice(0, 2)}
        </span>
        <span>
          <strong>{tool.name}</strong>
          <span className="small muted ic-sum">{tool.summary}</span>
        </span>
      </span>
      <span role="cell">
        <StatusPill
          value={status?.availability}
          label={status?.hosted ? "Verified result" : undefined}
        />
      </span>
      <span role="cell" className="small muted">
        {readinessDetail(tool, status, loading, failed)}
      </span>
      <span role="cell" className="ic-go" aria-hidden="true">
        <Icon name="chevron" size={14} />
      </span>
    </Link>
  );
}

function readinessDetail(
  tool: Tool,
  status: ToolStatus | undefined,
  loading: boolean,
  failed: boolean,
) {
  if (failed) return "Could not load readiness. Reload to retry.";
  if (loading) return "Checking readiness…";
  if (!status) return "The server did not report a status for this tool.";
  if (status.reason) return status.reason;
  if (status.version) return "Version " + status.version;
  if (status.availability !== "available") return "See tool details";
  if (tool.id === "defectdojo" || tool.id === "dependency-track")
    return "Connection verified by readback";
  if (tool.id === "mcp") return "Ready on the approved course scope";
  if (tool.id === "otel") return "Stage traces available on saved jobs";
  return "Ready for the approved scope";
}

export function ToolDetail() {
  const { tool: id } = useParams();
  const tool = toolById(id);
  const [params, setParams] = useSearchParams();
  const kind = id === "defectdojo" || id === "dependency-track" ? id : null;
  const connection = useContract<ServiceConnection>(
    "connections.get",
    { tool: kind ?? "" },
    kind !== null,
  );
  useTitle(tool?.name);
  if (!tool) return <NotFound />;
  if (tool.id === "hosted-models" || tool.id === "optional-models")
    return <HostedModels optional={tool.id === "optional-models"} />;
  const selected =
    connection.data?.mappings.find(
      (item) => item.id === params.get("mapping"),
    ) ?? connection.data?.mappings[0];
  const tabs = [
    { id: "overview", label: "Overview" },
    ...(tool.id === "defectdojo"
      ? [
          { id: "mapping", label: "Products & tests" },
          { id: "findings", label: "Findings" },
        ]
      : []),
    ...(tool.id === "dependency-track"
      ? [{ id: "projects", label: "Projects & BOMs" }]
      : []),
    { id: "history", label: "Operation history" },
    { id: "config", label: "Configuration" },
  ];
  const tab = tabs.some((t) => t.id === params.get("tab"))
    ? params.get("tab")!
    : "overview";
  return (
    <div className="page page-wide">
      <nav className="crumbs small" aria-label="Breadcrumb">
        <Link to="/integrations">Integrations</Link>{" "}
        <span aria-hidden="true">/</span> <span>{tool.category}</span>
      </nav>
      <PageHeader
        title={tool.name}
        description={tool.summary}
        meta={
          tool.link ? (
            <a
              className="small"
              href={tool.link}
              target="_blank"
              rel="noreferrer"
            >
              Upstream documentation <Icon name="external" size={12} />
            </a>
          ) : undefined
        }
      />
      <Tabs
        tabs={tabs}
        current={tab}
        label="Tool sections"
        hrefFor={(t) => {
          const next = new URLSearchParams(params);
          if (t === "overview") next.delete("tab");
          else next.set("tab", t);
          return toolPath(tool.id) + (next.size ? "?" + next.toString() : "");
        }}
      />
      {kind && tab !== "history" && tab !== "config" && (
        <Contract res={connection}>
          {(value) =>
            selected ? (
              <label>
                Mapped repository{" "}
                <select
                  value={selected.id}
                  onChange={(event) => {
                    const next = new URLSearchParams(params);
                    next.set("mapping", event.target.value);
                    setParams(next);
                  }}
                >
                  {value.mappings.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.repo} · {item.id}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <Empty title="No approved mapping in your repository scope" />
            )
          }
        </Contract>
      )}
      {tab === "overview" && (
        <Overview tool={tool}>
          {kind &&
            selected &&
            (connection.data?.publishable_mappings?.includes(selected.id) ? (
              <Publication
                key={kind + ":" + selected.id}
                kind={kind}
                mapping={selected.id}
              />
            ) : (
              <p className="small muted">
                A publication grant is required for this mapping.
              </p>
            ))}
        </Overview>
      )}
      {tab === "mapping" && selected && <DojoMapping mappingId={selected.id} />}
      {tab === "findings" && selected && (
        <DojoFindings mappingId={selected.id} />
      )}
      {tab === "projects" && selected && <Projects mappingId={selected.id} />}
      {tab === "history" &&
        (kind ? <ServiceHistory kind={kind} /> : <History tool={tool} />)}
      {tab === "config" && <Config tool={tool} />}
    </div>
  );
}

function Overview({
  tool,
  children,
}: {
  tool: Tool;
  children?: React.ReactNode;
}) {
  const st = useContract<ToolStatus>("tools.status", { tool: tool.id });
  const hosted = useContract<{ tools: Record<string, string> }>(
    "hosted.runs",
    undefined,
    Boolean(st.data?.hosted),
  );
  return (
    <div className="td-grid">
      <div>
        {tool.blocked && !st.data?.hosted && (
          <div className="unavailable">
            <div className="unavailable-head">
              <Icon name="alert" size={14} />
              <strong>Blocked</strong>
            </div>
            <p className="small">{tool.blocked}</p>
          </div>
        )}
        <Section title="Readiness">
          <Contract res={st} compact>
            {(s) => (
              <KV
                columns={2}
                items={[
                  ["Availability", <StatusPill value={s.availability} />],
                  ["Version", s.version || "—"],
                  ["Configured", s.configured ? "Yes" : "No"],
                  ["Eligible for selected scope", s.eligible ? "Yes" : "No"],
                  [
                    "Last check",
                    s.last_check ? relativeTime(s.last_check) : "Never",
                  ],
                  ["Reason", s.reason || "—"],
                ]}
              />
            )}
          </Contract>
        </Section>
        <Section title="Operations">
          {hosted.data?.tools[tool.id] && (
            <Link
              className="button primary"
              to={`/integrations/hosted-runs?tool=${encodeURIComponent(tool.id)}`}
            >
              Run {tool.name} on approved public input
            </Link>
          )}
          {tool.id === "defectdojo" || tool.id === "dependency-track" ? (
            children
          ) : tool.id === "codeql" && st.data?.run && st.data.execution ? (
            <div className="stack">
              <div className="row-actions">
                <Link className="button primary" to={runPath(st.data.run)}>
                  Open CodeQL results
                </Link>
                <a
                  className="button"
                  href={`https://github.com/Maaskk/penguin-code-governance/actions/runs/${encodeURIComponent(st.data.execution)}`}
                >
                  View OWASP execution
                </a>
              </div>
              {st.data.hosted && <HostedExecution receipt={st.data.hosted} />}
            </div>
          ) : st.data?.hosted ? (
            <HostedExecution receipt={st.data.hosted} />
          ) : tool.ops.length ? (
            <ul className="op-list">
              {tool.ops.map((o) => (
                <OpItem key={o.id} tool={tool} op={o} status={st.data} />
              ))}
            </ul>
          ) : (
            <Empty title="No operation defined">
              The interface for this tool has not been specified.
            </Empty>
          )}
        </Section>
      </div>
      <aside className="td-side">
        <h2>Scope</h2>
        <p className="small">{tool.scope}</p>
        {tool.restricted && (
          <p className="small">
            <Icon name="lock" size={12} /> Restricted: results are metadata-only
            and never enter general findings or model prompts.
          </p>
        )}
      </aside>
    </div>
  );
}

function HostedExecution({
  receipt,
}: {
  receipt: NonNullable<ToolStatus["hosted"]>;
}) {
  return (
    <div className="op-item">
      <div className="op-main">{receipt.summary}</div>
      <a
        className="button"
        href={`https://github.com/Maaskk/penguin-code-governance/actions/runs/${encodeURIComponent(receipt.run)}`}
      >
        View GitHub execution
      </a>
    </div>
  );
}

function OpItem({
  tool,
  op,
  status,
}: {
  tool: Tool;
  op: ToolOp;
  status?: ToolStatus;
}) {
  const identity = useIdentity();
  const enabled =
    !!identity.value?.canReview && status?.allowed_actions.includes("scan");
  const gate = !identity.value?.canReview
    ? "Reviewer access required."
    : status?.reason;
  const auditPath = "/audits/new?tool=" + encodeURIComponent(tool.id);
  const readPath =
    tool.id === "mcp" && status?.run
      ? runPath(status.run, "jobs")
      : tool.id === "otel"
        ? "/scans"
        : tool.id === "github-ci"
          ? "/pull-requests"
          : undefined;
  return (
    <li className="op-item">
      <div className="op-main">
        <strong>{op.label}</strong>
        <span className="small muted">{op.effect}</span>
        {op.id !== "preflight" && !enabled && gate && (
          <span className="small muted">{gate}</span>
        )}
      </div>
      {op.id === "preflight" && readPath ? (
        <Link className="button" to={readPath}>
          Open workspace
        </Link>
      ) : enabled && ["pmd", "semgrep", "bandit"].includes(tool.id) ? (
        <Link className="button primary" to={auditPath}>
          {op.label}
        </Link>
      ) : (
        <button type="button" disabled>
          {op.label}
        </button>
      )}
    </li>
  );
}

function Projects({ mappingId }: { mappingId: string }) {
  const projects = useContract<
    {
      id: string;
      name: string;
      version: string;
      components: number;
      component_rows: {
        name: string | null;
        version: string | null;
        purl: string | null;
      }[];
    }[]
  >("dtrack.projects", { mapping: mappingId });
  return (
    <Section title="Projects & BOMs">
      <Contract res={projects}>
        {(rows) =>
          rows.length ? (
            <ul>
              {rows.map((row) => (
                <li key={row.id}>
                  {row.name} · {row.version} · {row.components} components
                  {!!row.component_rows.length && (
                    <details>
                      <summary>Inspect components</summary>
                      <ul>
                        {row.component_rows.map((component, index) => (
                          <li key={component.purl ?? index}>
                            {component.name} {component.version}{" "}
                            {component.purl && <code>{component.purl}</code>}
                          </li>
                        ))}
                      </ul>
                    </details>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <Empty title="No mapped project" />
          )
        }
      </Contract>
    </Section>
  );
}

function History({ tool }: { tool: Tool }) {
  const res = useContract<OpRow[]>("tools.history", { tool: tool.id });
  const [open, setOpen] = useState<string>();
  return (
    <Section title="Operation history">
      <Contract res={res}>
        {(rows) =>
          !rows.length ? (
            <Empty title="No recorded operations" />
          ) : (
            <div className="table-wrap">
              <table className="grid">
                <thead>
                  <tr>
                    <th>Operation</th>
                    <th>State</th>
                    <th>Scope</th>
                    <th>Started</th>
                    <th>Duration</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <Fragment key={r.id}>
                      <tr
                        key={r.id}
                        className="hist-row"
                        aria-expanded={open === r.id}
                        tabIndex={0}
                        onClick={() =>
                          setOpen(open === r.id ? undefined : r.id)
                        }
                        onKeyDown={(e) =>
                          e.key === "Enter" &&
                          setOpen(open === r.id ? undefined : r.id)
                        }
                      >
                        <td>
                          <Link
                            className="mono"
                            to={jobPath(r.run, r.id)}
                            onClick={(event) => event.stopPropagation()}
                          >
                            {r.id.slice(0, 12)}
                          </Link>{" "}
                          · {r.op}
                        </td>
                        <td>
                          <StatusPill value={r.state} />
                        </td>
                        <td className="mono small">{r.scope}</td>
                        <td>{relativeTime(r.started)}</td>
                        <td>
                          {r.finished
                            ? Math.round(
                                (Date.parse(r.finished) -
                                  Date.parse(r.started)) /
                                  1000,
                              ) + " s"
                            : "—"}
                        </td>
                      </tr>
                      {open === r.id && (
                        <tr key={r.id + "-d"} className="hist-detail">
                          <td colSpan={5}>
                            <KV
                              columns={3}
                              items={[
                                [
                                  "Receipt",
                                  <span className="mono">
                                    {r.receipt || "none recorded"}
                                  </span>,
                                ],
                                ["Started", r.started],
                                ["Finished", r.finished || "—"],
                              ]}
                            />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Contract>
    </Section>
  );
}

function Config({ tool }: { tool: Tool }) {
  const external = ["defectdojo", "dependency-track"].includes(tool.id);
  const connection = useContract<{
    label: string;
    credential_present: boolean;
    last_test: string;
    test_state: string;
    api: string;
  }>("connections.get", { tool: tool.id }, external);
  return (
    <Section title="Configuration">
      {external ? (
        <Contract res={connection}>
          {(c) => (
            <KV
              columns={2}
              items={[
                ["Destination", c.label],
                [
                  "Credential",
                  c.credential_present
                    ? "Present (value never shown)"
                    : "Missing",
                ],
                [
                  "Last connection test",
                  <>
                    <StatusPill value={c.test_state} />{" "}
                    {relativeTime(c.last_test)}
                  </>,
                ],
                ["API", c.api],
              ]}
            />
          )}
        </Contract>
      ) : (
        <p className="small muted">
          Pinned in the worker registry by the operator. Versions and rulesets
          are reported by the status contract; nothing is editable from the
          browser.
        </p>
      )}
      <p className="small muted">
        Credentials are handled server-side through the operator channel. The
        browser never receives or sends tokens.
      </p>
    </Section>
  );
}

interface Mapping {
  product_type: { id: number; name: string };
  products: {
    id: number;
    name: string;
    engagements: {
      id: number;
      name: string;
      status: string;
      tests: {
        id: number;
        title: string;
        scan_type: string;
        last_import: string | null;
        findings: number;
      }[];
    }[];
  }[];
}
function DojoMapping({ mappingId }: { mappingId: string }) {
  const mapping = useContract<Mapping>("dojo.mapping", { mapping: mappingId });
  return (
    <Section title="Product type → product → engagement → test">
      <Contract res={mapping}>
        {(m) => (
          <div className="dojo-tree">
            <p className="small">
              Product type <b>{m.product_type.name}</b>{" "}
              <span className="mono muted">#{m.product_type.id}</span>
            </p>
            {m.products.map((p) => (
              <div key={p.id} className="dojo-node">
                <strong>{p.name}</strong>{" "}
                <span className="mono small muted">product #{p.id}</span>
                {p.engagements.map((e) => (
                  <div key={e.id} className="dojo-node">
                    <span>{e.name}</span>{" "}
                    <StatusPill
                      value={
                        e.status === "In Progress" ? "running" : "complete"
                      }
                      label={e.status}
                    />{" "}
                    <span className="mono small muted">engagement #{e.id}</span>
                    <ul className="dojo-tests">
                      {e.tests.map((t) => (
                        <li key={t.id}>
                          <span>{t.title}</span>
                          <span className="small muted">{t.scan_type}</span>
                          <span className="mono small muted">test #{t.id}</span>
                          <span className="small">
                            {t.last_import
                              ? "imported " + relativeTime(t.last_import)
                              : "never imported"}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            ))}
            <p className="small muted">
              Reimports target the stable test ID. close_old_findings stays
              false; incomplete scans never close findings.
            </p>
          </div>
        )}
      </Contract>
    </Section>
  );
}

interface DojoFinding {
  id: number;
  title: string;
  severity: string;
  active: boolean;
  verified: boolean;
  mitigated: boolean;
  case: string | null;
}
function DojoFindings({ mappingId }: { mappingId: string }) {
  const findings = useContract<DojoFinding[]>("dojo.findings", {
    mapping: mappingId,
  });
  return (
    <Section title="Findings readback">
      <Contract res={findings}>
        {(rows) => (
          <div className="table-wrap">
            <table className="grid">
              <thead>
                <tr>
                  <th>External ID</th>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Lifecycle</th>
                  <th>Internal case</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((f) => (
                  <tr key={f.id}>
                    <td className="mono">#{f.id}</td>
                    <td>{f.title}</td>
                    <td>{f.severity}</td>
                    <td>
                      {f.mitigated ? (
                        <StatusPill value="complete" label="Mitigated" />
                      ) : f.active ? (
                        <StatusPill
                          value="queued"
                          label={f.verified ? "Active · verified" : "Active"}
                        />
                      ) : (
                        <StatusPill value="unknown" label="Inactive" />
                      )}
                    </td>
                    <td className="small muted">
                      {f.case || "Not reconciled"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Contract>
    </Section>
  );
}
