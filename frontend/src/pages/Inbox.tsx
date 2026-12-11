import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { loadWorkspace, useResource, useSticky } from "../lib/api";
import { formatTime, humanize, shortPath, shortSha } from "../lib/format";
import {
  enc,
  inboxQuery,
  INBOX_PAGE,
  roomPath,
  runPath,
  withFilter,
  withPage,
} from "../lib/query";
import type {
  InboxPage,
  InboxRow,
  Investigation,
  Workspace,
} from "../lib/types";
import { useTitle } from "../Shell";
import { Empty, Load, Mono, PageHeader, Pager, State } from "../ui/kit";
import { Icon } from "../ui/icons";
import "./inbox.css";

const LIFECYCLE = [
  ["open", "Open"],
  ["investigating", "Investigating"],
  ["awaiting_evidence", "Awaiting evidence"],
  ["reviewed", "Reviewed"],
] as const;
const LEVELS = ["error", "warning", "note"] as const;

/** Immutable scanner fields fetched per run for the visible page only. */
function useEnrichment(rows: InboxRow[] | undefined) {
  const [byRun, set] = useState<Record<string, Workspace | null>>({});
  const runs = useMemo(
    () => [...new Set((rows || []).map((r) => r.run))],
    [rows],
  );
  useEffect(() => {
    let live = true;
    for (const run of runs)
      if (!(run in byRun))
        loadWorkspace(run).then(
          (w) => live && set((m) => ({ ...m, [run]: w })),
          () => live && set((m) => ({ ...m, [run]: null })),
        );
    return () => {
      live = false;
    };
  }, [runs]);
  return (row: InboxRow): Investigation | undefined =>
    byRun[row.run]?.investigations.find((i) => i.id === row.id);
}

const key = (r: InboxRow) => r.run + "/" + r.id;
const levelOf = (r: InboxRow) => r.priority || r.proposed_severity || "unknown";

/** "dev-reviewer" -> "DR". Display only. */
export function initials(name: string): string {
  const parts = name.split(/[-_.\s@]+/).filter(Boolean);
  return (
    (parts.length > 1 ? parts[0][0] + parts[1][0] : name.slice(0, 2)) || "?"
  ).toUpperCase();
}

/** Severity chip: letter square plus the word, so meaning never depends on color. */
export function SevChip({
  level,
  source = "scanner",
}: {
  level: string;
  source?: "scanner" | "proposed";
}) {
  const v = (LEVELS as readonly string[]).includes(level) ? level : "unknown";
  return (
    <span
      className={"sev-chip sev-chip-" + v}
      title={`${humanize(v)} (${source})`}
    >
      <b aria-hidden="true">{v === "unknown" ? "?" : v[0].toUpperCase()}</b>
      {v === "unknown" ? "Unknown" : humanize(v)}
      <span className="sr-only"> ({source})</span>
    </span>
  );
}

export function Avatar({ name, size = 26 }: { name: string; size?: number }) {
  return (
    <span
      className="avatar"
      style={{ width: size, height: size, fontSize: Math.round(size * 0.4) }}
      aria-hidden="true"
    >
      {initials(name)}
    </span>
  );
}

/** Live per-status totals for the current search and owner filters. */
function useLifecycleCounts(params: URLSearchParams) {
  const base = new URLSearchParams();
  for (const k of ["q", "owner"]) {
    const v = params.get(k);
    if (v) base.set(k, v);
  }
  base.set("limit", "1");
  const q = "/api/workspace/inbox/all?" + base.toString();
  const all = useResource<InboxPage>(q);
  const open = useResource<InboxPage>(q + "&status=open");
  const inv = useResource<InboxPage>(q + "&status=investigating");
  const wait = useResource<InboxPage>(q + "&status=awaiting_evidence");
  const done = useResource<InboxPage>(q + "&status=reviewed");
  return {
    "": all.data?.total,
    open: open.data?.total,
    investigating: inv.data?.total,
    awaiting_evidence: wait.data?.total,
    reviewed: done.data?.total,
  } as Record<string, number | undefined>;
}

export function Inbox() {
  useTitle("Inbox");
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const path = "/api/workspace/inbox/all?" + inboxQuery(params);
  const res = useResource<InboxPage>(path);
  const page = useSticky(
    res.data,
    params.get("q") + "|" + params.get("status") + "|" + params.get("owner"),
  );
  const detail = useEnrichment(page?.items);
  const counts = useLifecycleCounts(params);
  const selected =
    params.get("selected") || (page?.items[0] ? key(page.items[0]) : "");
  const current = page?.items.find((r) => key(r) === selected);
  const offset = Number(params.get("offset") || 0);
  const list = useRef<HTMLTableSectionElement>(null);
  const [q, setQ] = useState(params.get("q") || "");

  useEffect(() => {
    const t = setTimeout(() => {
      if ((params.get("q") || "") !== q)
        setParams(withFilter(params, "q", q), { replace: true });
    }, 250);
    return () => clearTimeout(t);
  }, [q, params, setParams]);

  function select(row: InboxRow, focus = false) {
    const next = new URLSearchParams(params);
    next.set("selected", key(row));
    setParams(next, { replace: true });
    if (focus)
      list.current
        ?.querySelector<HTMLElement>(`[data-key="${CSS.escape(key(row))}"]`)
        ?.focus();
  }

  function onKey(e: KeyboardEvent<HTMLTableSectionElement>) {
    if (!page?.items.length) return;
    // Read the focused row, not render state: rapid keypresses can outrun the URL update.
    const focused = (document.activeElement as HTMLElement | null)?.dataset.key;
    const i = Math.max(
      0,
      page.items.findIndex((r) => key(r) === (focused || selected)),
    );
    if (e.key === "ArrowDown" || e.key === "j") {
      e.preventDefault();
      select(page.items[Math.min(page.items.length - 1, i + 1)], true);
    } else if (e.key === "ArrowUp" || e.key === "k") {
      e.preventDefault();
      select(page.items[Math.max(0, i - 1)], true);
    } else if (e.key === "Enter" || e.key === "o") {
      e.preventDefault();
      navigate(roomPath(page.items[i].run, page.items[i].id));
    }
  }

  const status = params.get("status") || "";
  const frozen = params.has("through_event");
  const mix = useMemo(() => {
    const m: Record<string, number> = {
      error: 0,
      warning: 0,
      note: 0,
      unknown: 0,
    };
    for (const r of page?.items || []) {
      const l = levelOf(r);
      m[l in m ? l : "unknown"]++;
    }
    return m;
  }, [page]);
  const shown = page?.items.length || 0;
  const tabs: (readonly [string, string])[] = [["", "All"], ...LIFECYCLE];

  return (
    <div className="page page-wide inbox-page">
      <PageHeader
        eyebrow="Work"
        title="Inbox"
        description="Scanner findings and engineer reports across your authorized repositories. Priorities shown here are machine-assigned; human decisions live in each investigation."
      />

      <section className="ib-band" aria-label="Inbox summary">
        <div className="ib-status" role="group" aria-label="Lifecycle status">
          {tabs.map(([s, label]) => (
            <button
              key={s}
              type="button"
              className={"ib-tab ib-tab-" + (s || "all")}
              aria-pressed={status === s}
              onClick={() =>
                setParams(withFilter(params, "status", s), { replace: true })
              }
            >
              <span className="ib-tab-top">
                <span className="ib-tab-dot" aria-hidden="true" />
                <span className="ib-tab-label">{label}</span>
              </span>
              <span className="ib-tab-n">
                {counts[s] === undefined
                  ? "·"
                  : counts[s]!.toLocaleString("en")}
              </span>
            </button>
          ))}
        </div>
        <div className="ib-mix">
          <span className="ib-mix-label">
            This page by scanner priority
            <b>{shown}</b>
          </span>
          <span className="ib-mix-bar" aria-hidden="true">
            {(["error", "warning", "note", "unknown"] as const).map((l) =>
              mix[l] ? (
                <span
                  key={l}
                  className={"ib-mix-" + l}
                  style={{ width: `${(100 * mix[l]) / (shown || 1)}%` }}
                />
              ) : null,
            )}
          </span>
          <span className="ib-mix-legend">
            {LEVELS.map((l) => (
              <span key={l}>
                <i className={"ib-mix-" + l} aria-hidden="true" />
                {humanize(l)} <b>{mix[l]}</b>
              </span>
            ))}
          </span>
        </div>
      </section>

      <div className="ib-toolbar" role="search">
        <label className="ib-search">
          <Icon name="search" size={15} />
          <span className="sr-only">Search title, file, owner or family</span>
          <input
            data-page-search
            type="search"
            maxLength={200}
            placeholder="Search title, file, owner, family"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <kbd aria-hidden="true">/</kbd>
        </label>
        <label className="ib-owner">
          <Icon name="user" size={14} />
          <span className="sr-only">Owner</span>
          <select
            value={params.get("owner") || ""}
            onChange={(e) =>
              setParams(withFilter(params, "owner", e.target.value), {
                replace: true,
              })
            }
          >
            <option value="">Everyone</option>
            <option value="me">Assigned to me</option>
          </select>
        </label>
        {page && (
          <span className="ib-count">
            <b>{page.total.toLocaleString("en")}</b> investigation
            {page.total === 1 ? "" : "s"}
            {frozen &&
              ` · frozen at event #${page.snapshot.through_event} while paging`}
            {frozen && (
              <button
                type="button"
                className="link-button"
                onClick={() =>
                  setParams(withFilter(params, "_", ""), { replace: true })
                }
              >
                Show latest
              </button>
            )}
          </span>
        )}
        <span className="kbd-hint ib-keys" aria-hidden="true">
          <kbd>j</kbd>
          <kbd>k</kbd> move <kbd>Enter</kbd> open
        </span>
      </div>

      <div className="split ib-split">
        <div className="split-main">
          {res.error && !page ? (
            <Load res={res} context="the inbox">
              {() => null}
            </Load>
          ) : !page ? (
            <Load res={res} label="Loading investigations" rows={8}>
              {() => null}
            </Load>
          ) : page.items.length ? (
            <div className="table-wrap ib-table" aria-busy={res.loading}>
              <table className="grid inbox-table" role="grid">
                <caption className="sr-only">
                  Investigations, use arrow keys or j and k to move, Enter to
                  open
                </caption>
                <thead>
                  <tr>
                    <th scope="col" className="w-priority">
                      Priority
                    </th>
                    <th scope="col">Investigation</th>
                    <th scope="col" className="w-repo">
                      Repository
                    </th>
                    <th scope="col" className="w-status">
                      Status · Owner
                    </th>
                  </tr>
                </thead>
                <tbody ref={list} onKeyDown={onKey}>
                  {page.items.map((r) => {
                    const d = detail(r);
                    const isSel = key(r) === selected;
                    return (
                      <tr
                        key={key(r)}
                        data-key={key(r)}
                        tabIndex={isSel ? 0 : -1}
                        aria-selected={isSel}
                        className={
                          "ib-row ib-row-" +
                          levelOf(r) +
                          (isSel ? " selected" : "")
                        }
                        onClick={() => select(r)}
                        onDoubleClick={() => navigate(roomPath(r.run, r.id))}
                      >
                        <td>
                          <SevChip
                            level={levelOf(r)}
                            source={r.priority ? "scanner" : "proposed"}
                          />
                        </td>
                        <td className="cell-title">
                          <Link
                            to={roomPath(r.run, r.id)}
                            tabIndex={-1}
                            onClick={(e) => e.stopPropagation()}
                          >
                            {r.title}
                          </Link>
                          <span
                            className="ib-path"
                            title={d?.file ? `${d.file}:${d.line}` : undefined}
                          >
                            {d ? (
                              d.origin === "manual" ? (
                                <>
                                  <Icon name="user" size={12} />
                                  <span>Engineer report</span>
                                </>
                              ) : (
                                <>
                                  <Icon name="file" size={12} />
                                  <span className="mono ib-file">
                                    {shortPath(d.file)}:{d.line}
                                  </span>
                                  <span className="ib-tool">
                                    {[
                                      ...new Set(d.evidence.map((o) => o.tool)),
                                    ].join(" + ")}
                                  </span>
                                </>
                              )
                            ) : (
                              <span>…</span>
                            )}
                          </span>
                        </td>
                        <td>
                          <span className="ib-repo">
                            <span className="ib-repo-av" aria-hidden="true">
                              {(r.repo.split("/")[1] ||
                                r.repo)[0]?.toUpperCase()}
                            </span>
                            <span className="ib-repo-text">
                              <span className="repo-cell">{r.repo}</span>
                              <span className="ib-sha mono">
                                {shortSha(r.commit)}
                              </span>
                            </span>
                          </span>
                        </td>
                        <td>
                          <span className="ib-status-cell">
                            <State value={r.status} />
                            {r.owner ? (
                              <span className="ib-owner-cell">
                                <Avatar name={r.owner} size={24} />
                                <span className="one-line">{r.owner}</span>
                              </span>
                            ) : (
                              <span className="ib-owner-cell ib-unassigned">
                                <span
                                  className="avatar avatar-empty"
                                  aria-hidden="true"
                                />
                                Unassigned
                              </span>
                            )}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty title="No investigations match">
              {params.get("q") || params.get("status") || params.get("owner")
                ? "Clear a filter to widen the list."
                : "No scan has been published to repositories you can access."}
            </Empty>
          )}
          {page && page.total > INBOX_PAGE && (
            <Pager
              offset={offset}
              limit={INBOX_PAGE}
              shown={page.items.length}
              total={page.total}
              onPage={(o) => setParams(withPage(params, o, page.snapshot))}
              label="investigations"
            />
          )}
        </div>
        <aside className="split-side" aria-label="Selected investigation">
          {current ? (
            <Preview row={current} item={detail(current)} />
          ) : (
            <Empty title="Nothing selected" />
          )}
        </aside>
      </div>
    </div>
  );
}

function Preview({ row, item }: { row: InboxRow; item?: Investigation }) {
  const last = item?.history[item.history.length - 1];
  const stage = LIFECYCLE.findIndex(([s]) => s === row.status);
  const tools = item ? [...new Set(item.evidence.map((o) => o.tool))] : [];
  return (
    <div className={"ib-preview lvl-" + levelOf(row)}>
      <div className="ib-preview-band">
        <div className="ib-preview-chips">
          <SevChip
            level={levelOf(row)}
            source={row.priority ? "scanner" : "proposed"}
          />
          <State value={row.status} />
        </div>
        <h2>{row.title}</h2>
        <span className="ib-preview-repo">
          <Icon name="repo" size={13} />
          <Link to={runPath(row.run)}>{row.repo}</Link>
          <span className="mono">@ {shortSha(row.commit, 10)}</span>
        </span>
      </div>

      <ol className="ib-stepper" aria-label="Lifecycle">
        {LIFECYCLE.map(([s, label], i) => (
          <li
            key={s}
            className={i < stage ? "past" : i === stage ? "now" : "next"}
            aria-current={i === stage ? "step" : undefined}
          >
            <span className="ib-step-dot" aria-hidden="true" />
            <span className="ib-step-label">{label}</span>
          </li>
        ))}
      </ol>

      {item ? (
        <>
          <div className="ib-stats">
            <div>
              <b>{item.evidence.length}</b>
              <span>observation{item.evidence.length === 1 ? "" : "s"}</span>
            </div>
            <div>
              <b>{tools.length}</b>
              <span>scanner{tools.length === 1 ? "" : "s"}</span>
            </div>
            <div>
              <b>{item.history.length}</b>
              <span>review event{item.history.length === 1 ? "" : "s"}</span>
            </div>
          </div>
          <dl className="ib-facts">
            <div>
              <dt>Location</dt>
              <dd>
                {item.file ? (
                  <Mono>{`${item.file}:${item.line}`}</Mono>
                ) : (
                  "Engineer report"
                )}
              </dd>
            </div>
            {item.evidence.length > 0 && (
              <div>
                <dt>Observations</dt>
                <dd className="ib-obs">
                  {item.evidence.map((o, i) => (
                    <span key={i} className="tool-chip">
                      {o.tool}/{o.rule}
                    </span>
                  ))}
                </dd>
              </div>
            )}
            <div>
              <dt>Owner</dt>
              <dd>
                {row.owner ? (
                  <span className="ib-owner-cell">
                    <Avatar name={row.owner} size={22} />
                    {row.owner}
                  </span>
                ) : (
                  "Unassigned"
                )}
              </dd>
            </div>
          </dl>
          <div className={"ib-decision" + (item.decision ? " decided" : "")}>
            <span className="ib-decision-label">Human decision</span>
            <strong>
              {item.decision
                ? `${humanize(item.decision.status)} · ${humanize(item.decision.priority)}`
                : "Not decided"}
            </strong>
          </div>
          {last && (
            <p className="ib-last">
              <Icon name="clock" size={12} />v{last.version}{" "}
              {humanize(last.kind)} by {last.value.reviewer || "unknown"} ·{" "}
              {formatTime(last.value.recorded_at)}
            </p>
          )}
        </>
      ) : (
        <p className="small muted">
          Loading the investigation’s scanner context…
        </p>
      )}
      <Link className="button primary ib-open" to={roomPath(row.run, row.id)}>
        Open investigation <Icon name="chevron" size={14} />
      </Link>
      <Link className="ib-similar" to={`/inbox?q=${enc(row.title)}`}>
        Find similar titles
      </Link>
    </div>
  );
}
