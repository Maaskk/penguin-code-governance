import { lazy, Suspense, useState, type FormEvent } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api, enc, useRead, type Workspace, type Investigation } from "./api";
const SourceEditor = lazy(() => import("./SourceEditor"));
function Source({ path }: { path: string }) {
  const { data, error } = useRead<{
    text: string;
    start: number;
    id: string;
    blob: string;
  }>(path);
  return data ? (
    <>
      <Suspense fallback={<pre>{data.text}</pre>}>
        <SourceEditor text={data.text} start={data.start} />
      </Suspense>
      <details>
        <summary>Plain text excerpt</summary>
        <pre>{data.text}</pre>
      </details>
      <small>
        Citation {data.id} · Blob {data.blob}
      </small>
    </>
  ) : (
    <div className={"source-state " + (error ? "unavailable" : "")} role="status">
      <strong>{error ? "Source not verified" : "Retrieving exact revision"}</strong>
      <p>{error || "Loading source…"}</p>
      {error && <small>The scanner observation remains available. Do not infer a verified finding from missing source.</small>}
    </div>
  );
}
function Review({
  item,
  run,
  refresh,
}: {
  item: Investigation;
  run: string;
  refresh: () => Promise<void>;
}) {
  const [action, setAction] = useState("decision"),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState("");
  const [draftVersion, setVersion] = useState(item.version);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const fields = Object.fromEntries(new FormData(form));
    const body: Record<string, unknown> = {
      ...fields,
      expected_version: draftVersion,
    };
    if (action === "assignment") body.owner = fields.owner || null;
    if (action === "evidence-response")
      body.request_version = Number(fields.request_version);
    const root = "/api/workspace/" + enc(run) + "/" + enc(item.id);
    const path =
      action === "decision"
        ? "/api/runs/" + enc(run) + "/findings/" + enc(item.id) + "/decision"
        : root + "/" + action;
    setBusy(true);
    try {
      await api(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      setVersion(draftVersion + 1);
      form.reset();
      setMessage("Saved");
      await refresh();
    } catch (err) {
      setMessage(String(err));
      await refresh().catch(() => {});
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit}>
      <label>
        Review action
        <select value={action} onChange={(e) => setAction(e.target.value)}>
          {[
            "decision",
            "assignment",
            "notes",
            "status",
            ...(item.evidence_requests?.some((r) => !r.resolved)
              ? ["evidence-response"]
              : []),
          ].map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
      </label>
      <div key={action}>
        {action === "decision" ? (
          <>
            <label>
              Decision
              <select name="status">
                {["confirmed", "dismissed", "deferred"].map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </label>
            <label>
              Adjudicated priority
              <select
                name="priority"
                defaultValue={
                  item.decision?.priority ||
                  item.proposed_severity ||
                  item.priority
                }
              >
                {["error", "warning", "note"].map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </label>
            <label>
              Reason
              <textarea name="reason" required />
            </label>
          </>
        ) : action === "assignment" ? (
          <label>
            Reviewer account
            <input name="owner" defaultValue={item.owner || ""} />
          </label>
        ) : action === "status" ? (
          <label>
            Lifecycle
            <select name="status">
              {["open", "investigating", "awaiting_evidence", "reviewed"].map(
                (v) => (
                  <option key={v}>{v}</option>
                ),
              )}
            </select>
          </label>
        ) : (
          <>
            {action === "notes" ? (
              <label>
                Note type
                <select name="kind">
                  <option>comment</option>
                  <option>evidence_request</option>
                </select>
              </label>
            ) : (
              <label>
                Request
                <select name="request_version">
                  {item.evidence_requests
                    ?.filter((r) => !r.resolved)
                    .map((r) => (
                      <option key={r.version} value={r.version}>
                        {r.text}
                      </option>
                    ))}
                </select>
              </label>
            )}
            <label>
              Message
              <textarea name="text" required />
            </label>
          </>
        )}
      </div>
      {draftVersion !== item.version ? (
        <button
          type="button"
          onClick={() => {
            setVersion(item.version);
            setMessage("Draft retained. Review it before saving.");
          }}
        >
          Use current version {item.version}
        </button>
      ) : (
        <button disabled={busy}>Save {action}</button>
      )}
      <p role="status">{message}</p>
    </form>
  );
}
function Case({ run, id }: { run: string; id: string }) {
  const path = "/api/workspace/" + enc(run);
  const initial = useRead<Workspace>(path),
    [fresh, setFresh] = useState<Workspace>();
  const [params, update] = useSearchParams(),
    [width, setWidth] = useState("balanced");
  const data = fresh || initial.data,
    item = data?.investigations.find((i) => i.id === id);
  if (!data || !item)
    return (
      <p role="status">
        {initial.error ||
          (data ? "Investigation unavailable" : "Loading investigation…")}
      </p>
    );
  const index = Number(params.get("observation") || 0),
    obs = item.evidence[index];
  return (
    <>
      <header className="case-heading">
        <small className="case-breadcrumb">
          <Link to="/">Investigations</Link> /{" "}
          <Link to={"/runs/" + enc(run)}>{data.repo}</Link> /{" "}
          {data.commit.slice(0, 12)}
        </small>
        <div className="case-title-row">
          <h1>{item.title}</h1>
          <span className={"severity-label sev-" + (item.priority || item.proposed_severity || "unknown")}>
            {item.priority || item.proposed_severity || "Unknown severity"}
          </span>
        </div>
        <div className="case-context">
          <span>{item.evidence.length ? "Scanner investigation" : "Engineer-submitted report"}</span>
          <span className="status-text">{item.status.replace("_", " ")}</span>
          <span>{item.owner || "Unassigned"}</span>
        </div>
      </header>
      <label className="pane-size">
        Panel layout
        <select value={width} onChange={(e) => setWidth(e.target.value)}>
          <option value="balanced">Balanced</option>
          <option value="wide">Wide evidence</option>
        </select>
      </label>
      <div className={"panes " + width}>
        <section className="panel observation-rail">
          <h2>Observations <span className="count">{item.evidence.length}</span></h2>
          <small>Select original scanner evidence</small>
          {item.evidence.map((x, i) => (
            <button
              key={i}
              className={index === i ? "selected" : ""}
              aria-pressed={index === i}
              onClick={() => update({ observation: String(i) })}
            >
              <span className="observation-tool">{x.tool}</span>
              <small>{x.rule}</small>
              <small className="mono">L{x.line}</small>
            </button>
          ))}
          {!item.evidence.length && (
            <p>{item.description || "No scanner observation published."}</p>
          )}
        </section>
        <section className="panel evidence-workbench">
          <h2>Scanner evidence</h2>
          {obs ? (
            <>
              <div className="file-heading mono">
                <strong>{obs.file}</strong><span>L{obs.line}</span>
              </div>
              <h2 className="source-heading">Verified source</h2>
              <Source path={path + "/" + enc(id) + "/source/" + index} />
              <div className="scanner-claim">
                <h3>Scanner claim</h3>
                <p>{obs.message}</p>
                <dl className="fact-grid">
                  <div><dt>Scanner receipt</dt><dd>{String(data.tools[obs.tool] || "Unknown")}</dd></div>
                  <div><dt>Raw severity</dt><dd>{obs.raw_severity ?? "Omitted"}</dd></div>
                  <div><dt>Effective severity</dt><dd>{obs.severity}</dd></div>
                </dl>
                <details>
                  <summary>Artifact reference</summary>
                  <code className="artifact-ref">{obs.source_ref || "Unavailable"}</code>
                </details>
                <details>
                  <summary>Original observation</summary>
                  <pre>{JSON.stringify(obs, null, 2)}</pre>
                </details>
              </div>
            </>
          ) : (
            <p>Source unavailable for this selection.</p>
          )}
        </section>
        <section className="panel review-inspector">
          <h2>Review inspector</h2>
          <small>
            Lifecycle · {item.status} · v{item.version}
          </small>
          <p>{item.owner || "Unassigned"}</p>
          {item.asvs_topic && (
            <small>
              {item.asvs_topic} · {item.asvs_assessment?.status || "Unassessed"}
            </small>
          )}
          <dl className="review-facts">
            <div><dt>Suggested severity</dt><dd>{item.priority || item.proposed_severity || "Unknown"}</dd></div>
            <div><dt>Human adjudication</dt><dd>{item.decision?.priority || "Pending"}</dd></div>
          </dl>
          {data.can_review ? (
            <Review
              item={item}
              run={run}
              refresh={async () => setFresh(await api<Workspace>(path))}
            />
          ) : (
            <p>Read-only access</p>
          )}
        </section>
      </div>
      <h2 className="history-heading">Review history</h2>
      {item.history.length ? (
        item.history.map((h) => (
          <details key={h.version}>
            <summary>
              v{h.version} · {h.kind} ·{" "}
              {String(h.value.reviewer || "Unknown reviewer")}
            </summary>
            <p>
              {String(
                h.value.reason ||
                  h.value.text ||
                  h.value.status ||
                  h.value.owner ||
                  h.kind,
              )}
            </p>
            <small>{String(h.value.recorded_at || "Time unavailable")}</small>
            <pre>{JSON.stringify(h.value, null, 2)}</pre>
          </details>
        ))
      ) : (
        <p>No human review recorded.</p>
      )}
    </>
  );
}
export function Room() {
  const { run = "", id = "" } = useParams();
  return <Case key={run + "/" + id} run={run} id={id} />;
}
