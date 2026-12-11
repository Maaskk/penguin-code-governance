import { useState } from "react";
import { useResource, useSticky } from "../lib/api";
import { humanize, plural, shortSha, STATE_NOTES } from "../lib/format";
import { enc } from "../lib/query";
import type { DependencyPage } from "../lib/types";
import { useTitle } from "../Shell";
import { Icon } from "../ui/icons";
import { CopyButton, Json, Load, Mono, PageHeader, Pager } from "../ui/kit";
import {
  Card,
  IconChip,
  Illustration,
  Pill,
  RunPicker,
  useRunParam,
} from "../ui/RunPicker";

type Kind = "components" | "vulnerabilities" | "candidate_links";
const KINDS: [Kind, string][] = [
  ["components", "Components"],
  ["vulnerabilities", "Advisories"],
  ["candidate_links", "Candidate links"],
];
type Row = Record<string, any>;

export function Dependencies() {
  useTitle("Dependencies");
  const picker = useRunParam();
  return (
    <div className="page an-page">
      <PageHeader
        eyebrow="Analysis"
        title="Dependencies"
        description="SBOM inventory and scanner advisories published with a scan. Applicability to your code is not assessed; a missing inventory is not a clean result."
        actions={<RunPicker picker={picker} />}
      />
      {picker.run && <DependencyView key={picker.run} run={picker.run} />}
    </div>
  );
}

const ARTIFACT_LOOK: Record<string, { label: string; what: string }> = {
  sbom: { label: "SBOM", what: "components" },
  trivy: { label: "Trivy", what: "advisories" },
};

export function DependencyView({ run }: { run: string }) {
  const [kind, setKind] = useState<Kind>("components");
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);
  const res = useResource<DependencyPage>(
    `/api/runs/${enc(run)}/dependencies?kind=${kind}&limit=50&offset=${offset}&q=${enc(q)}`,
  );
  const page = useSticky(res.data, run + kind);
  if (res.error)
    return (
      <Load res={res} context="the dependency inventory">
        {() => null}
      </Load>
    );
  if (!page)
    return (
      <Load res={res} rows={5}>
        {() => null}
      </Load>
    );
  if (page.status === "not_published")
    return (
      <div className="ov-card">
        <Illustration icon="deps" title="No dependency inventory for this scan">
          The scan for {page.repo} @ {shortSha(page.commit)} did not include an
          SBOM or dependency scan. This is unknown, not clean.
        </Illustration>
      </div>
    );
  return (
    <div className="stack">
      <div className="art-cards">
        {Object.entries(page.artifacts || {}).map(([name, a]) => {
          const look = ARTIFACT_LOOK[name] || { label: name, what: "records" };
          return (
            <article key={name} className="art-card">
              <IconChip
                name={name === "sbom" ? "deps" : "alert"}
                tint={name === "sbom" ? "blue" : "amber"}
                large
              />
              <div className="art-body">
                <strong>
                  {look.label}{" "}
                  {name === "sbom" && page.sbom_spec_version && (
                    <span className="small muted">
                      CycloneDX {page.sbom_spec_version}
                    </span>
                  )}
                </strong>
                <span className="art-n">
                  {a.count.toLocaleString("en")}
                  <small>{look.what}</small>
                </span>
                <span>
                  <Pill value={a.status} />
                </span>
                {a.sha256 && (
                  <span className="digest-chip" title={a.sha256}>
                    {shortSha(a.sha256, 12)}
                    <CopyButton value={a.sha256} />
                  </span>
                )}
              </div>
            </article>
          );
        })}
        <article className="art-card">
          <IconChip name="info" large />
          <div className="art-body">
            <strong>Applicability</strong>
            <span className="art-n" style={{ fontSize: 18 }}>
              Not assessed
            </span>
            <span className="small muted">{STATE_NOTES.not_assessed}</span>
          </div>
        </article>
      </div>
      <Card
        title="Inventory"
        id="inventory-h"
        aside={
          <span className="an-count">
            <b>{plural(page.total, "row")}</b>
          </span>
        }
      >
        <div className="an-toolbar" style={{ marginBottom: 14 }}>
          <div className="pillbar" role="group" aria-label="Inventory view">
            {KINDS.map(([k, l]) => (
              <button
                key={k}
                type="button"
                aria-pressed={kind === k}
                onClick={() => {
                  setKind(k);
                  setOffset(0);
                }}
              >
                {l}
              </button>
            ))}
          </div>
          <label className="search">
            <Icon name="search" size={14} />
            <span className="sr-only">Search inventory</span>
            <input
              data-page-search
              type="search"
              maxLength={128}
              placeholder="Name, version, PURL, advisory ID"
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setOffset(0);
              }}
            />
          </label>
        </div>
        {page.items.length ? (
          <div className="table-wrap" aria-busy={res.loading}>
            {kind === "components" ? (
              <Components rows={page.items} />
            ) : kind === "vulnerabilities" ? (
              <Advisories rows={page.items} />
            ) : (
              <Links rows={page.items} />
            )}
          </div>
        ) : (
          <Illustration icon="search" title="No rows match">
            Try a package name, version or advisory identifier.
          </Illustration>
        )}
        <Pager
          offset={offset}
          limit={50}
          shown={page.items.length}
          total={page.total}
          onPage={setOffset}
          label="rows"
        />
      </Card>
    </div>
  );
}

function Components({ rows }: { rows: Row[] }) {
  return (
    <table className="grid">
      <thead>
        <tr>
          <th scope="col">Component</th>
          <th scope="col">Version</th>
          <th scope="col">Type</th>
          <th scope="col">Package URL</th>
          <th scope="col">Source record</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.source_ref || r.purl}>
            <th scope="row">
              <span className="pkg-name">{r.name}</span>
            </th>
            <td>
              <Pill
                tone="neutral"
                label={<span className="mono">{r.version}</span>}
              />
            </td>
            <td>{humanize(r.type)}</td>
            <td className="mono small">{r.purl}</td>
            <td className="mono small ref">{r.source_ref}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** CVSS qualitative bands (FIRST CVSS v3.x/v4.0 specification). */
function band(score: number) {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "none";
}
function severityTone(s: string | undefined) {
  switch ((s || "").toUpperCase()) {
    case "CRITICAL":
    case "HIGH":
      return "error";
    case "MEDIUM":
      return "warn";
    case "LOW":
      return "neutral";
    default:
      return "muted";
  }
}

function Advisories({ rows }: { rows: Row[] }) {
  return (
    <table className="grid">
      <thead>
        <tr>
          <th scope="col">Advisory</th>
          <th scope="col">Package</th>
          <th scope="col">Scanner severity</th>
          <th scope="col">CVSS (by source)</th>
          <th scope="col">Fixed in</th>
          <th scope="col">Target</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.source_ref}>
            <th scope="row" className="mono">
              {r.vulnerability_id}
              <span className="sub">
                {(r.vulnerability_metadata || [])
                  .filter((m: Row) => m.kind === "cwe")
                  .map((m: Row) => m.value)
                  .join(", ")}
              </span>
            </th>
            <td>
              <span className="pkg-name">{r.package?.name}</span>{" "}
              <span className="mono small">{r.package?.installed_version}</span>
              <span className="sub mono small">{r.package?.purl}</span>
            </td>
            <td>
              <Pill
                tone={severityTone(r.scanner_severity)}
                label={r.scanner_severity || "Not given"}
              />
            </td>
            <td className="small">
              {(r.cvss || []).length ? (
                r.cvss.map((c: Row) => (
                  <div
                    key={c.source + c.version}
                    className="cvss"
                    title={c.vector}
                  >
                    <span
                      className={"cvss-score band-" + band(Number(c.score))}
                    >
                      {c.score}
                    </span>
                    <small>
                      {humanize(band(Number(c.score)))}
                      <br />v{c.version} · {c.source}
                    </small>
                  </div>
                ))
              ) : (
                <span className="muted">None published</span>
              )}
            </td>
            <td>
              {r.package?.fixed_version ? (
                <span className="fix-chip">
                  <Icon name="check" size={12} />
                  {r.package.fixed_version}
                </span>
              ) : (
                <span className="muted small">Not given</span>
              )}
            </td>
            <td className="small">
              {r.target} <span className="muted">({r.ecosystem})</span>
              <Json value={r} summary="Original" />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Links({ rows }: { rows: Row[] }) {
  return (
    <table className="grid">
      <thead>
        <tr>
          <th scope="col">Advisory record</th>
          <th scope="col">Component record</th>
          <th scope="col">Relationship</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i}>
            <td className="mono small ref">
              <Mono>{r.vulnerability_ref}</Mono>
            </td>
            <td className="mono small ref">
              <Mono>{r.component_ref}</Mono>
            </td>
            <td className="small">
              <Pill
                tone="accent"
                label={humanize(r.relationship || "candidate")}
              />
              <span className="sub">
                Exact package identity, not reachability
              </span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
