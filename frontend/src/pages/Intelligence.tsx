import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useResource, useSticky } from "../lib/api";
import { humanize, shortSha, STATE_NOTES } from "../lib/format";
import { enc } from "../lib/query";
import type { CatalogPage, CatalogSource } from "../lib/types";
import { useTitle } from "../Shell";
import { Icon, type IconName } from "../ui/icons";
import {
  Empty,
  ExternalLink,
  KV,
  Load,
  Mono,
  Notice,
  PageHeader,
  Pager,
} from "../ui/kit";
import { Card, IconChip, Illustration, Pill } from "../ui/RunPicker";

const KINDS: [string, string][] = [
  ["weaknesses", "CWE"],
  ["requirements", "ASVS"],
  ["advisories", "CVE advisories"],
  ["cve_records", "CVE records"],
  ["kev", "KEV"],
  ["epss", "EPSS"],
  ["osv", "OSV"],
  ["attack_patterns", "CAPEC"],
  ["certfr", "CERT-FR"],
];
const RELATED: Record<string, string> = {
  weaknesses: "attack_patterns",
  advisories: "osv",
  cve_records: "certfr",
  kev: "certfr",
};
const SOURCE_LOOK: Record<
  string,
  { icon: IconName; tint: "" | "blue" | "amber" | "teal" | "red" }
> = {
  weaknesses: { icon: "alert", tint: "red" },
  requirements: { icon: "policy", tint: "teal" },
  kev: { icon: "intel", tint: "amber" },
  advisories: { icon: "report", tint: "blue" },
  cve_records: { icon: "report", tint: "blue" },
  epss: { icon: "activity", tint: "" },
  osv: { icon: "deps", tint: "blue" },
  attack_patterns: { icon: "layers", tint: "" },
  certfr: { icon: "info", tint: "teal" },
};
const LIMIT = 25;

export function Intelligence() {
  useTitle("Intelligence");
  const [params, setParams] = useSearchParams();
  const kind = params.get("kind") || "weaknesses";
  const offset = Number(params.get("offset") || 0);
  const [q, setQ] = useState(params.get("q") || "");
  const selected = params.get("id");
  const sources = useResource<{ snapshot: string; sources: CatalogSource[] }>(
    "/api/catalog/sources",
  );
  const res = useResource<CatalogPage>(
    `/api/catalog/${enc(kind)}?q=${enc(params.get("q") || "")}&limit=${LIMIT}&offset=${offset}`,
  );
  const page = useSticky(res.data, kind + "|" + params.get("q"));
  const set = (patch: Record<string, string | null>) => {
    const n = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) v ? n.set(k, v) : n.delete(k);
    setParams(n, { replace: true });
  };
  useEffect(() => {
    const t = setTimeout(
      () => (params.get("q") || "") !== q && set({ q, offset: null, id: null }),
      250,
    );
    return () => clearTimeout(t);
  });
  const item = page?.items.find((i) => String(i.id) === selected);
  return (
    <div className="page page-wide an-page">
      <PageHeader
        eyebrow="Analysis"
        title="Vulnerability intelligence"
        description="Read-only catalog snapshot. Entries describe weaknesses, requirements and advisories; they never assert that your code is affected."
        actions={
          sources.data && (
            <span className="snap-chip" title={sources.data.snapshot}>
              <Icon name="layers" size={13} />
              snapshot {shortSha(sources.data.snapshot, 12)}
            </span>
          )
        }
      />
      {sources.error ? (
        <Notice title="Catalog unavailable">
          {sources.error.status === 503
            ? "The server has no valid catalog snapshot configured. Intelligence lookups stay unavailable until an operator installs one."
            : `The catalog could not be read (HTTP ${sources.error.status}).`}
        </Notice>
      ) : (
        <Load res={sources} rows={2}>
          {(d) => (
            <div className="src-cards" aria-label="Snapshot sources">
              {d.sources.map((s) => {
                const look = SOURCE_LOOK[s.kind] || {
                  icon: "intel" as IconName,
                  tint: "" as const,
                };
                return (
                  <article key={s.name} className="src-card">
                    <div className="src-top">
                      <IconChip name={look.icon} tint={look.tint} />
                      <span className="src-name">
                        <strong>{s.name.toUpperCase()}</strong>
                        <small>{humanize(s.kind)}</small>
                      </span>
                      <span style={{ marginLeft: "auto" }}>
                        <Pill
                          tone="accent"
                          label={
                            /^\d/.test(s.version) ? `v${s.version}` : s.version
                          }
                        />
                      </span>
                    </div>
                    <div className="src-count">
                      {s.count.toLocaleString("en")}
                      <small>records</small>
                    </div>
                    <div className="src-meta">
                      <span>
                        <Icon name="clock" size={12} />
                        Retrieved {s.retrieved_at || "date not recorded"}
                      </span>
                      <ExternalLink href={s.url}>Origin</ExternalLink>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </Load>
      )}
      <nav className="pillbar" aria-label="Catalog">
        {KINDS.map(([k, l]) => (
          <button
            key={k}
            type="button"
            aria-current={k === kind ? "page" : undefined}
            onClick={() => set({ kind: k, offset: null, id: null })}
          >
            {l}
          </button>
        ))}
      </nav>
      <div className="an-grid">
        <Card
          className="an-span-8"
          title={KINDS.find(([k]) => k === kind)?.[1] || humanize(kind)}
          id="catalog-h"
          aside={
            page && (
              <span className="an-count">
                <b>{page.total.toLocaleString("en")}</b> entries ·{" "}
                <span title={STATE_NOTES[page.applicability]}>
                  applicability {humanize(page.applicability)}
                </span>
              </span>
            )
          }
        >
          <div className="an-toolbar" style={{ marginBottom: 14 }}>
            <label className="search">
              <Icon name="search" size={14} />
              <span className="sr-only">Search this catalog</span>
              <input
                data-page-search
                type="search"
                maxLength={128}
                placeholder="Identifier or text"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </label>
          </div>
          {res.error && !page ? (
            <Load res={res} context="this catalog">
              {() => null}
            </Load>
          ) : !page ? (
            <Load res={res} rows={8}>
              {() => null}
            </Load>
          ) : page.items.length ? (
            <>
              <div className="table-wrap" aria-busy={res.loading}>
                <table className="grid">
                  <thead>
                    <tr>
                      <th scope="col">Identifier</th>
                      <th scope="col">Title</th>
                      <th scope="col">Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((i) => (
                      <tr
                        key={String(i.id)}
                        className={String(i.id) === selected ? "selected" : ""}
                      >
                        <td>
                          <button
                            type="button"
                            className="link-button mono"
                            aria-pressed={String(i.id) === selected}
                            onClick={() => set({ id: String(i.id) })}
                          >
                            {String(i.id)}
                          </button>
                        </td>
                        <td>{String(i.title ?? i.description ?? "")}</td>
                        <td className="small muted">{summary(i)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager
                offset={offset}
                limit={LIMIT}
                shown={page.items.length}
                total={page.total}
                onPage={(o) => set({ offset: String(o), id: null })}
                label="entries"
              />
            </>
          ) : (
            <Illustration
              icon="search"
              title={
                page.status === "not_in_snapshot"
                  ? "Not in this snapshot"
                  : "No entries match"
              }
            >
              {STATE_NOTES[page.status] || "Try another identifier or term."}
            </Illustration>
          )}
        </Card>
        <aside className="an-span-4" aria-label="Catalog entry">
          {item ? (
            <Entry kind={kind} item={item} />
          ) : (
            <div className="entry-card">
              <div className="entry-empty">
                <IconChip name="intel" large />
                <strong>Select an entry</strong>
                <span>
                  Its fields and source-reported relations appear here.
                </span>
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

function summary(i: Record<string, unknown>): string {
  const keys = [
    "abstraction",
    "status",
    "level",
    "vendor",
    "product",
    "date_added",
    "score",
    "percentile",
    "published",
    "modified",
  ];
  return keys
    .filter((k) => i[k] !== undefined && i[k] !== null && i[k] !== "")
    .map((k) => `${humanize(k)} ${String(i[k])}`)
    .join(" · ");
}

function Entry({
  kind,
  item,
}: {
  kind: string;
  item: Record<string, unknown>;
}) {
  const rel = RELATED[kind];
  const related = useResource<CatalogPage>(
    rel ? `/api/catalog/${rel}/${enc(String(item.id))}/related?limit=10` : null,
  );
  return (
    <div className="entry-card">
      <div className="entry-head">
        <code>
          {String(item.id)} · {String(item.source || kind)}
        </code>
        <h2>{String(item.title ?? item.id)}</h2>
      </div>
      <div className="entry-body">
        <KV
          items={Object.entries(item)
            .filter(([k]) => !["id", "title"].includes(k))
            .map(([k, v]) => [
              humanize(k),
              typeof v === "object" ? (
                <Mono>{JSON.stringify(v)}</Mono>
              ) : (
                String(v)
              ),
            ])}
        />
        {rel && (
          <>
            <h3>Related {humanize(rel)}</h3>
            <Load res={related} context="related entries" rows={2}>
              {(r) =>
                r.items.length ? (
                  <ul className="related-list">
                    {r.items.map((x) => (
                      <li key={String(x.id)}>
                        <Mono>{String(x.id)}</Mono> {String(x.title ?? "")}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <Empty title={STATE_NOTES[r.status] || humanize(r.status)} />
                )
              }
            </Load>
          </>
        )}
        <Pill tone="muted" label="Applicability not assessed" />
      </div>
    </div>
  );
}
