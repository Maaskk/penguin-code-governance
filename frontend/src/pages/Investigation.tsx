import { useEffect, useMemo, useState, type KeyboardEvent } from "react";
import type React from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import {
  ApiError,
  forgetWorkspace,
  post,
  useResource,
  useSticky,
} from "../lib/api";
import { explain } from "../lib/errors";
import { humanize, shortSha, STATE_NOTES } from "../lib/format";
import { enc, runPath } from "../lib/query";
import type {
  Citation,
  FindingIntelligence,
  Investigation as Item,
  Observation,
  Workspace,
} from "../lib/types";
import { usePrefs } from "../lib/prefs";
import { languageFor, tokenizeLine, type LineState } from "../lib/highlight";
import { useTitle } from "../Shell";
import { Icon } from "../ui/icons";
import {
  Badge,
  CopyButton,
  ExternalLink,
  Json,
  KV,
  Level,
  Load,
  Mono,
  Notice,
  Sha,
  State,
} from "../ui/kit";
import { Avatar, DecisionGlyph, History, ReviewForms } from "../ui/review";
import type { IconName } from "../ui/icons";
import "./room.css";

/** Snyk-style severity square + label. Always text; source keeps machine vs human apart. */
function SevChip({ level, source }: { level?: string | null; source: string }) {
  const v =
    level && ["error", "warning", "note"].includes(level) ? level : "unknown";
  return (
    <span className={"sev-chip sev-" + v} title={`${humanize(v)} (${source})`}>
      <b aria-hidden="true">{v === "unknown" ? "?" : v[0].toUpperCase()}</b>
      {v === "unknown" ? "Unknown" : humanize(v)}
      <span className="sev-src">{source}</span>
    </span>
  );
}

/** Two-letter tool monogram with a stable hue. */
function ToolAvatar({ tool }: { tool: string }) {
  let hash = 0;
  for (const c of tool) hash = (hash * 33 + c.charCodeAt(0)) >>> 0;
  return (
    <span
      className="tool-av"
      style={{ "--tool-h": 200 + (hash % 140) } as React.CSSProperties}
      aria-hidden="true"
    >
      {tool.slice(0, 2).replace(/^./, (c) => c.toUpperCase())}
    </span>
  );
}

export function Investigation() {
  const { run = "", id = "" } = useParams();
  const res = useResource<Workspace>(`/api/workspace/${enc(run)}`);
  const ws = useSticky(res.data, run);
  const item = ws?.investigations.find((i) => i.id === id);
  useTitle(item?.title || "Investigation");
  const refresh = () => {
    forgetWorkspace(run);
    res.reload();
  };
  if (!ws)
    return (
      <div className="page">
        <Load
          res={res}
          context="this scan"
          label="Loading investigation"
          rows={10}
        >
          {() => null}
        </Load>
      </div>
    );
  if (!item)
    return (
      <div className="page">
        <Notice title="Investigation not found">
          No investigation <Mono>{id}</Mono> exists in this scan, or it is
          outside your repository scope.{" "}
          <Link to={runPath(run)}>Open the scan</Link>.
        </Notice>
      </div>
    );
  return (
    <Room run={run} ws={ws} item={item} refresh={refresh} stale={res.loading} />
  );
}

function Room({
  run,
  ws,
  item,
  refresh,
  stale,
}: {
  run: string;
  ws: Workspace;
  item: Item;
  refresh: () => void;
  stale: boolean;
}) {
  const [params, setParams] = useSearchParams();
  const index = Math.min(
    Math.max(0, Number(params.get("observation") || 0)),
    Math.max(0, item.evidence.length - 1),
  );
  const obs = item.evidence[index];
  const reviewers = useMemo(
    () =>
      [
        ...new Set(
          ws.investigations
            .flatMap((i) => [
              i.owner,
              ...i.history.map((h) => h.value.reviewer),
            ])
            .filter((x): x is string => !!x),
        ),
      ].sort(),
    [ws],
  );
  const tools = [...new Set(item.evidence.map((o) => o.tool))];
  const [source, setSource] = useState<SourceStatus>("loading");
  return (
    <div className="page page-room">
      <header
        className={
          "case-hero sev-edge-" +
          (item.priority || item.proposed_severity || "unknown")
        }
      >
        <nav className="crumbs small" aria-label="Breadcrumb">
          <Link to="/inbox">Inbox</Link>
          <Icon name="chevron" size={12} />
          <Link to={runPath(run)}>{ws.repo}</Link>
          <Icon name="chevron" size={12} />
          <span className="mono">{shortSha(ws.commit, 12)}</span>
          {stale && <span className="refreshing">Refreshing…</span>}
        </nav>
        <div className="case-title">
          <SevChip
            level={item.priority || item.proposed_severity}
            source={item.origin === "manual" ? "proposed" : "scanner"}
          />
          <h1>{item.title}</h1>
        </div>
        <div className="case-meta">
          <Link to={runPath(run)} className="meta-chip">
            <span className="repo-av" aria-hidden="true">
              {ws.repo.split("/")[1]?.[0]?.toUpperCase() || "?"}
            </span>
            {ws.repo}
          </Link>
          {item.file && (
            <span
              className="meta-chip mono"
              title={`${item.file}:${item.line}`}
            >
              <Icon name="file" size={13} />
              <span className="meta-path">
                {item.file}:{item.line}
              </span>
            </span>
          )}
          <span className="meta-chip">
            <Icon
              name={item.origin === "manual" ? "report" : "scan"}
              size={13}
            />
            {item.origin === "manual"
              ? "Engineer report"
              : `${tools.join(" + ")} · ${item.family}`}
          </span>
          <span className="meta-chip">
            <Avatar name={item.owner} size={20} />
            {item.owner || "Unassigned"}
          </span>
          <span className={"life-pill life-" + item.status}>
            <i aria-hidden="true" />
            {humanize(item.status)}
          </span>
          <span className={"human-pill" + (item.decision ? " on" : "")}>
            {item.decision
              ? `Human: ${humanize(item.decision.status)} · ${humanize(item.decision.priority)}`
              : "No human decision"}
          </span>
          <span className="ver-pill">v{item.version}</span>
        </div>
        <EvidenceChain item={item} source={obs ? source : "none"} />
      </header>
      <div className="room">
        <ObservationRail
          item={item}
          index={index}
          ws={ws}
          onSelect={(i) =>
            setParams({ observation: String(i) }, { replace: true })
          }
        />
        <section className="room-center" aria-label="Evidence">
          {obs ? (
            <>
              <SourcePane
                run={run}
                item={item}
                obs={obs}
                index={index}
                commit={ws.commit}
                onStatus={setSource}
              />
              <Claim obs={obs} ws={ws} />
            </>
          ) : (
            <ManualReport item={item} />
          )}
          <MachineContext
            run={run}
            item={item}
            canReview={ws.can_review}
            refresh={refresh}
          />
          <section className="panel history-card" aria-labelledby="history-h">
            <div className="panel-head">
              <h2 id="history-h">
                <span className="head-icon" aria-hidden="true">
                  <Icon name="clock" size={15} />
                </span>
                Review history
              </h2>
              <span className="small muted">
                Append-only · {item.history.length} entries
              </span>
            </div>
            <History item={item} />
          </section>
        </section>
        <aside className="room-inspector panel" aria-labelledby="inspector-h">
          <div className="panel-head">
            <h2 id="inspector-h">
              <span className="head-icon" aria-hidden="true">
                <Icon name="user" size={15} />
              </span>
              Review
            </h2>
            <span className="ver-pill">v{item.version}</span>
          </div>
          <Decision item={item} />
          {item.evidence_requests?.length ? <Requests item={item} /> : null}
          {ws.can_review ? (
            <ReviewForms
              key={item.id}
              run={run}
              item={item}
              user={ws.user}
              reviewers={reviewers}
              refresh={refresh}
            />
          ) : (
            <Notice title="Read-only access">
              Viewer accounts can read evidence and history but cannot record
              decisions, notes or assignments.
            </Notice>
          )}
        </aside>
      </div>
    </div>
  );
}

function ObservationRail({
  item,
  index,
  ws,
  onSelect,
}: {
  item: Item;
  index: number;
  ws: Workspace;
  onSelect: (i: number) => void;
}) {
  function keys(e: KeyboardEvent<HTMLDivElement>) {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const next = Math.max(
      0,
      Math.min(
        item.evidence.length - 1,
        index + (e.key === "ArrowDown" ? 1 : -1),
      ),
    );
    onSelect(next);
    e.currentTarget
      .querySelectorAll<HTMLButtonElement>("button")
      [next]?.focus();
  }
  return (
    <nav className="room-rail panel" aria-labelledby="rail-h">
      <div className="panel-head">
        <h2 id="rail-h">Observations</h2>
        <span className="count">{item.evidence.length}</span>
      </div>
      {item.correlation && (
        <p
          className="rail-note small"
          title={
            item.correlation === "candidate_shared_location"
              ? "Grouped by file, line and rule family"
              : undefined
          }
        >
          <Icon name="layers" size={13} />
          <span>
            <b>Machine grouping</b> {humanize(item.correlation)}
          </span>
        </p>
      )}
      {item.evidence.length ? (
        <div
          className="rail-list"
          role="listbox"
          aria-label="Scanner observations"
          onKeyDown={keys}
        >
          {item.evidence.map((o, i) => (
            <button
              key={i}
              type="button"
              role="option"
              aria-selected={i === index}
              tabIndex={i === index ? 0 : -1}
              className={"obs-card" + (i === index ? " selected" : "")}
              onClick={() => onSelect(i)}
            >
              <span className="obs-top">
                <ToolAvatar tool={o.tool} />
                <span className="obs-id">
                  <strong>{o.tool}</strong>
                  <span className="mono">{o.rule}</span>
                </span>
              </span>
              <span className="obs-meta">
                <Level level={o.severity} />
                <span className="line-pill mono">L{o.line}</span>
                <span className="obs-state">{o.state}</span>
              </span>
              <span
                className={
                  "obs-receipt" +
                  (ws.tools[o.tool] === "complete" ? "" : " partial")
                }
              >
                <i aria-hidden="true" />
                Receipt{" "}
                {humanize(
                  String(ws.tools[o.tool] || "not recorded"),
                ).toLowerCase()}
              </span>
            </button>
          ))}
        </div>
      ) : (
        <p className="small muted">
          No scanner observation. This investigation was reported by an
          engineer.
        </p>
      )}
    </nav>
  );
}

function SourcePane({
  run,
  item,
  obs,
  index,
  commit,
  onStatus,
}: {
  run: string;
  item: Item;
  obs: Observation;
  index: number;
  commit: string;
  onStatus: (s: SourceStatus) => void;
}) {
  const res = useResource<Citation>(
    `/api/workspace/${enc(run)}/${enc(item.id)}/source/${index}`,
  );
  const prefs = usePrefs();
  useEffect(() => {
    onStatus(
      res.data
        ? "verified"
        : res.error
          ? res.error.status === 403
            ? "restricted"
            : "unavailable"
          : "loading",
    );
  }, [res.data, res.error, onStatus]);
  const lang = languageFor(obs.file);
  return (
    <section className="panel source" aria-labelledby="source-h">
      <div className="panel-head">
        <h2 id="source-h" className="mono path">
          {obs.file}
          <span className="muted">:{obs.line}</span>
        </h2>
        <span className="src-right">
          {res.data && (
            <span className="range-pill mono">
              L{res.data.start}–{res.data.end}
            </span>
          )}
          <span className="small muted mono">@ {shortSha(commit, 12)}</span>
        </span>
      </div>
      {res.data ? (
        <>
          <pre
            tabIndex={0}
            className={"code" + (prefs.wrapSource ? " wrap" : "")}
            aria-label={`Verified source lines ${res.data.start} to ${res.data.end}`}
          >
            {highlight(res.data.text, lang).map((tokens, i) => {
              const n = res.data!.start + i;
              const hit = n === obs.line;
              return (
                <span key={n} className={"code-line" + (hit ? " hit" : "")}>
                  <span className="ln" aria-hidden="true">
                    {n}
                  </span>
                  <span className="lc">
                    {tokens.length
                      ? tokens.map((t, j) => (
                          <span key={j} className={"tk-" + t.kind}>
                            {t.text}
                          </span>
                        ))
                      : " "}
                  </span>
                  {hit && <span className="sr-only"> (reported line)</span>}
                </span>
              );
            })}
          </pre>
          <div className="citation small">
            <Badge tone="ok">
              <Icon name="check" size={12} /> Bytes verified at this revision
            </Badge>
            <span>
              Blob <Mono>{shortSha(res.data.blob, 12)}</Mono>
            </span>
            <span>
              File SHA-256{" "}
              <Mono title={res.data.sha256}>
                {shortSha(res.data.sha256, 12)}
              </Mono>
            </span>
            <span>
              Citation <Sha value={res.data.id} n={10} />
            </span>
          </div>
          <p className="hint">
            Verification proves these bytes exist at this revision. It does not
            prove the scanner claim is true.
          </p>
        </>
      ) : res.error ? (
        <SourceUnavailable error={res.error} obs={obs} />
      ) : (
        <div className="code code-loading" role="status">
          Retrieving the exact revision…
        </div>
      )}
    </section>
  );
}

function SourceUnavailable({
  error,
  obs,
}: {
  error: ApiError;
  obs: Observation;
}) {
  const restricted = error.status === 403;
  const e = explain(error.status, error.detail, "this observation");
  return (
    <div
      className={"source-missing" + (restricted ? " restricted" : "")}
      role="status"
    >
      <Icon name={restricted ? "lock" : "alert"} size={18} />
      <div>
        <strong>
          {restricted
            ? "Source restricted"
            : error.status === 503
              ? "Source not verified"
              : e.title}
        </strong>
        <p>
          {restricted
            ? "A secret candidate was reported in this file, so the server withholds source and model assistance. Use the restricted manual workflow."
            : error.status === 503
              ? "The server could not read and verify this file at the scanned revision (no operator checkout, or a citation mismatch). No source is shown rather than unverified text."
              : e.body}
        </p>
        <p className="small muted">
          The original scanner observation below remains the evidence:{" "}
          <Mono>{obs.source_ref || "no artifact reference"}</Mono>. Do not infer
          a verified finding from missing source.
        </p>
      </div>
    </div>
  );
}

function Claim({ obs, ws }: { obs: Observation; ws: Workspace }) {
  const receipt = ws.coverage?.[obs.tool]?.head;
  const tiles: [string, React.ReactNode, IconName][] = [
    [
      "Raw severity",
      obs.raw_severity ?? <span className="muted">Omitted by scanner</span>,
      "alert",
    ],
    ["Effective severity", <Level level={obs.severity} />, "layers"],
    ["Severity source", humanize(obs.severity_source), "info"],
    ["Baseline state", obs.state, "commit"],
    ["Scanner receipt", <State value={ws.tools[obs.tool]} />, "check"],
    ["Location index", String(obs.location_index ?? "None"), "file"],
  ];
  return (
    <section className="panel claim" aria-labelledby="claim-h">
      <div className="panel-head">
        <h2 id="claim-h">
          <span className="head-icon" aria-hidden="true">
            <Icon name="scan" size={15} />
          </span>
          Scanner claim
        </h2>
        <Badge tone="muted">Original record · immutable</Badge>
      </div>
      <blockquote className="claim-quote">
        <span className="q-mark" aria-hidden="true">
          “
        </span>
        <p>{obs.message}</p>
        <footer>
          <ToolAvatar tool={obs.tool} />
          <Mono>{`${obs.tool} / ${obs.rule}`}</Mono>
        </footer>
      </blockquote>
      <dl className="claim-tiles">
        {tiles.map(([label, value, icon]) => (
          <div key={label} className="ctile">
            <dt>
              <Icon name={icon} size={12} />
              {label}
            </dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {receipt?.issues.length ? (
        <Notice tone="warn" title="Partial scanner coverage">
          Head artifact diagnostics: {receipt.issues.map(humanize).join(", ")}.{" "}
          {STATE_NOTES.incomplete}
        </Notice>
      ) : null}
      {obs.vulnerability_metadata?.length ? (
        <p className="rule-meta small">
          <span>Rule metadata</span>
          {obs.vulnerability_metadata.map((m) => (
            <span
              key={m.value}
              className="cwe-chip"
              title={`From ${humanize(m.origin)}; not verified`}
            >
              {m.value}
            </span>
          ))}
          <span className="muted">scanner-reported, not verified</span>
        </p>
      ) : null}
      <div className="ref-box">
        <span className="ref-label">Artifact reference</span>
        {obs.source_ref ? (
          <>
            <code title="SARIF artifact SHA-256 and JSON pointer to the original result">
              {obs.source_ref}
            </code>
            <CopyButton
              value={obs.source_ref}
              label="Copy artifact reference"
            />
          </>
        ) : (
          <span className="muted">Not recorded</span>
        )}
      </div>
      <Json value={obs} summary="Original observation JSON" />
    </section>
  );
}

function ManualReport({ item }: { item: Item }) {
  const submitted = item.history.find((h) => h.kind === "submitted");
  return (
    <section className="panel" aria-labelledby="manual-h">
      <div className="panel-head">
        <h2 id="manual-h">Engineer report</h2>
        <Badge tone="muted">No scanner evidence</Badge>
      </div>
      <p>{item.description}</p>
      <KV
        items={[
          [
            "Proposed severity",
            <Level level={item.proposed_severity} source="proposed" />,
          ],
          ["Reported by", submitted?.value.reviewer || "Not recorded"],
        ]}
      />
    </section>
  );
}

function MachineContext({
  run,
  item,
  canReview,
  refresh,
}: {
  run: string;
  item: Item;
  canReview: boolean;
  refresh: () => void;
}) {
  const [lookup, setLookup] = useState(false);
  const intel = useResource<FindingIntelligence>(
    lookup
      ? `/api/runs/${enc(run)}/findings/${enc(item.id)}/intelligence`
      : null,
  );
  if (item.origin === "manual") return null;
  const a = item.asvs_assessment;
  return (
    <section className="panel machine" aria-labelledby="machine-h">
      <div className="panel-head">
        <h2 id="machine-h">
          <span className="head-icon machine-icon" aria-hidden="true">
            <Icon name="agent" size={15} />
          </span>
          Machine context
        </h2>
        <Badge tone="warn">Proposals, not decisions</Badge>
      </div>
      {a ? (
        <div className="asvs">
          <div className="asvs-head">
            <span className="asvs-badge">
              <Icon name="policy" size={14} />
              ASVS {a.id}
            </span>
            <span className="lvl-pill">Level {a.level}</span>
            <State value={a.status} note />
          </div>
          <p className="asvs-q">{a.question}</p>
          <p className="small muted">
            Bound to {a.evidence_refs?.length || 0} observation reference(s).{" "}
            <ExternalLink href={a.source}>Requirement source</ExternalLink>
          </p>
        </div>
      ) : item.asvs_topic ? (
        <p className="small">
          Topic {item.asvs_topic}; no assessment recorded.
        </p>
      ) : (
        <p className="small muted">
          No ASVS requirement mapping for this rule family.
        </p>
      )}
      {item.advice && (
        <Notice
          tone="accent"
          title={`Local model question (${item.advice.model})`}
        >
          {item.advice.question}
        </Notice>
      )}
      <div className="row-actions">
        {!lookup ? (
          <button
            type="button"
            onClick={() => setLookup(true)}
            disabled={!item.taxonomy}
          >
            Look up catalog entries
          </button>
        ) : null}
        {!item.taxonomy && (
          <span className="small muted">
            No CWE/CVE identifiers in scanner metadata.
          </span>
        )}
        {canReview && <AssistButton run={run} item={item} refresh={refresh} />}
      </div>
      {lookup && (
        <Load res={intel} context="catalog intelligence" rows={3}>
          {(d) => (
            <div className="intel">
              <p className="small">
                <State value={d.status} note />{" "}
                <span className="muted">{STATE_NOTES[d.status]}</span>
              </p>
              <ul className="plain">
                {d.catalog_matches.map((m, i) => (
                  <li key={i}>
                    <Mono>{m.id}</Mono> in {humanize(m.kind)}:{" "}
                    <State value={m.status} />{" "}
                    {m.items.map((x) => String(x.title || x.id)).join("; ")}
                  </li>
                ))}
              </ul>
              {d.snapshot && (
                <p className="small muted">
                  Catalog snapshot {shortSha(d.snapshot, 12)} · applicability{" "}
                  {humanize(d.applicability)}
                </p>
              )}
            </div>
          )}
        </Load>
      )}
    </section>
  );
}

/** Existing classic feature: ask the operator's local model for one verification question. */
function AssistButton({
  run,
  item,
  refresh,
}: {
  run: string;
  item: Item;
  refresh: () => void;
}) {
  const [state, set] = useState<{ busy?: boolean; error?: ApiError }>({});
  if (item.evidence.some((o) => o.tool === "gitleaks")) return null;
  return (
    <>
      <button
        type="button"
        disabled={state.busy}
        title="Runs the operator's local model only. Manual review remains available."
        onClick={async () => {
          set({ busy: true });
          try {
            await post(
              `/api/runs/${enc(run)}/findings/${enc(item.id)}/assist`,
              undefined,
            );
            set({});
            refresh();
          } catch (e) {
            set({ error: e as ApiError });
          }
        }}
      >
        Ask local model for a question
      </button>
      {state.error && (
        <span className="small muted" role="status">
          {explain(state.error.status, state.error.detail).body}
        </span>
      )}
    </>
  );
}

function Decision({ item }: { item: Item }) {
  const d = item.decision;
  return (
    <div className={"decision-card" + (d ? " decided dc-" + d.status : "")}>
      <span className="dc-label">Current human decision</span>
      <div className="dc-row">
        <span className="dc-icon" aria-hidden="true">
          <DecisionGlyph kind={d ? d.status : "none"} />
        </span>
        <strong>
          {d
            ? `${humanize(d.status)} · ${humanize(d.priority)} priority`
            : "None recorded"}
        </strong>
      </div>
      {d && (
        <>
          <p>{d.reason}</p>
          <span className="dc-by">
            <Avatar name={d.reviewer} size={20} />
            {d.reviewer} · v{d.version}
          </span>
        </>
      )}
    </div>
  );
}

function Requests({ item }: { item: Item }) {
  return (
    <div className="requests">
      <span className="small muted">Evidence requests</span>
      <ul className="plain">
        {item.evidence_requests!.map((r) => (
          <li key={r.version} className={r.resolved ? "answered" : "open"}>
            <Badge tone={r.resolved ? "neutral" : "warn"}>
              {r.resolved ? "Answered" : "Open"}
            </Badge>
            <span>{r.text}</span>
            {r.response && <p className="small muted">↳ {r.response}</p>}
          </li>
        ))}
      </ul>
    </div>
  );
}

type SourceStatus =
  | "loading"
  | "verified"
  | "unavailable"
  | "restricted"
  | "none";

/** Exact bytes are preserved: tokens only add color, their concatenation equals the line. */
function highlight(text: string, lang: ReturnType<typeof languageFor>) {
  let state: LineState = {};
  return text.split("\n").map((line) => {
    const r = tokenizeLine(line, lang, state);
    state = r.state;
    return r.tokens;
  });
}

/** The review flow at a glance, from recorded data only. */
function EvidenceChain({ item, source }: { item: Item; source: SourceStatus }) {
  const asvs = item.asvs_assessment?.status;
  const steps: {
    label: string;
    value: string;
    tone: string;
    icon: IconName;
  }[] = [
    {
      label: "Scanner claim",
      value: item.evidence.length
        ? `${item.evidence.length} observation${item.evidence.length === 1 ? "" : "s"}`
        : "Engineer report",
      tone: "done",
      icon: "scan",
    },
    {
      label: "Source",
      value:
        source === "verified"
          ? "Bytes verified"
          : source === "restricted"
            ? "Restricted"
            : source === "unavailable"
              ? "Not verified"
              : source === "none"
                ? "No source"
                : "Checking…",
      tone:
        source === "verified"
          ? "ok"
          : source === "restricted" || source === "unavailable"
            ? "warn"
            : "idle",
      icon: source === "restricted" ? "lock" : "file",
    },
    {
      label: "Machine context",
      value: asvs ? humanize(asvs) : item.taxonomy ? "Taxonomy only" : "None",
      tone: asvs ? "warn" : item.taxonomy ? "done" : "idle",
      icon: "agent",
    },
    {
      label: "Human decision",
      value: item.decision
        ? `${humanize(item.decision.status)} · ${humanize(item.decision.priority)}`
        : item.evidence_requests?.some((r) => !r.resolved)
          ? "Awaiting evidence"
          : "Pending",
      tone: item.decision ? "decided" : "idle",
      icon: "user",
    },
  ];
  return (
    <ol className="stepper" aria-label="Evidence chain">
      {steps.map((s, i) => (
        <li key={s.label} className={"step step-" + s.tone}>
          <span className="step-node" aria-hidden="true">
            <Icon
              name={s.tone === "ok" || s.tone === "decided" ? "check" : s.icon}
              size={15}
            />
          </span>
          <span className="step-text">
            <span className="step-n">Step {i + 1}</span>
            <span className="chain-label">{s.label}</span>
            <span className="chain-value">{s.value}</span>
          </span>
        </li>
      ))}
    </ol>
  );
}
