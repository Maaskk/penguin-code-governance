import { Overview, Compliance } from "./Governance";
import { Studio, Pipelines, Evidence, ResearchLab } from "./Artifacts";
import { useState, type FormEvent } from "react";
import {
  Link,
  useNavigate,
  useParams,
  useSearchParams,
} from "react-router-dom";
import { api, enc, room, useRead, type Run, type Workspace } from "./api";
export function Catalog() {
  const [params, set] = useSearchParams(),
    offset = Number(params.get("offset") || 0);
  const repo = params.get("repo") || "";
  const { data, error } = useRead<Run[]>(
    "/api/runs?limit=25&offset=" + offset + (repo ? "&repo=" + enc(repo) : ""),
  );
  return (
    <>
      <small>Security / Repositories</small>
      <h1>{repo || "Repository scans"}</h1>
      {data ? (
        <>
          <div className="rows">
            {data.map((r) => (
              <Link className="row" key={r.id} to={"/runs/" + enc(r.id)}>
                <span>
                  <strong>{r.repo}</strong>
                  <small>
                    {r.title} · {r.commit}
                  </small>
                </span>
                <span className="chip">{r.findings} findings</span>
              </Link>
            ))}
            {!data.length && <p>No scans on this page.</p>}
          </div>
          <footer>
            <button
              disabled={!offset}
              onClick={() =>
                set({ repo, offset: String(Math.max(0, offset - 25)) })
              }
            >
              Previous
            </button>
            <button
              disabled={data.length < 25}
              onClick={() => set({ repo, offset: String(offset + 25) })}
            >
              Next
            </button>
          </footer>
        </>
      ) : (
        <p>{error || "Loading scans…"}</p>
      )}
    </>
  );
}
function Intake({ run }: { run: string }) {
  const navigate = useNavigate(),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const [identity, setIdentity] = useState({ content: "", token: "" });
  async function send(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const content = JSON.stringify(
      Object.fromEntries(new FormData(e.currentTarget)),
    );
    const token =
      content === identity.content ? identity.token : crypto.randomUUID();
    setIdentity({ content, token });
    setBusy(true);
    setError("");
    try {
      const result = await api<{ id: string }>(
        "/api/workspace/" + enc(run) + "/reports",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Idempotency-Key": token,
          },
          body: content,
        },
      );
      navigate(room(run, result.id));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="panel" onSubmit={send}>
      <label>
        Title
        <input name="title" minLength={3} maxLength={160} required />
      </label>
      <label>
        Description
        <textarea name="description" required />
      </label>
      <label>
        Proposed severity
        <select name="proposed_severity">
          <option>note</option>
          <option>warning</option>
          <option>error</option>
        </select>
      </label>
      <button disabled={busy}>Submit report</button>
      <p role="status">{error}</p>
    </form>
  );
}
export function RunView() {
  const { run = "" } = useParams(),
    [params, set] = useSearchParams(),
    tab = params.get("view") || "Investigations";
  const path = "/api/workspace/" + enc(run),
    { data, error } = useRead<Workspace>(path);
  if (!data) return <p>{error || "Loading revision…"}</p>;
  return (
    <>
      <small>
        <Link to="/repositories">Repositories</Link> / Scan run
      </small>
      <h1>{data.repo}</h1>
      <code>{data.commit}</code>
      <p>
        <a href={"/report.md?run=" + enc(run)}>Markdown</a> ·{" "}
        <a href={"/report.sarif?run=" + enc(run)}>SARIF</a> ·{" "}
        <a href={"/?run=" + enc(run)}>Original report</a>
      </p>
      <div className="filters">
        {[
          "Investigations",
          "Evidence",
          "Coverage",
          "Overview",
          "Compliance",
          "Agent Studio",
          "Research",
          "Pipelines",
          ...(data.can_review ? ["Submit report"] : []),
        ].map((t) => (
          <button
            className={tab === t ? "selected" : ""}
            key={t}
            onClick={() => set({ view: t })}
          >
            {t}
          </button>
        ))}
      </div>
      {tab === "Overview" ? (
        <Overview run={run} data={data} />
      ) : tab === "Compliance" ? (
        <Compliance run={run} data={data} />
      ) : tab === "Agent Studio" ? (
        <Studio key={run} path={path} run={run} />
      ) : tab === "Research" ? (
        <ResearchLab path={path} />
      ) : tab === "Evidence" ? (
        <Evidence run={run} data={data} />
      ) : tab === "Pipelines" ? (
        <Pipelines path={path} />
      ) : tab === "Coverage" ? (
        <>
          <h2>Recorded scanner coverage</h2>
          <pre>{JSON.stringify(data.tools, null, 2)}</pre>
          <h2>Baseline and head receipts</h2>
          {data.coverage ? (
            <pre>{JSON.stringify(data.coverage, null, 2)}</pre>
          ) : (
            <p>Coverage receipts unavailable for this scan.</p>
          )}
        </>
      ) : tab === "Submit report" && data.can_review ? (
        <Intake key={run} run={run} />
      ) : (
        <div className="rows">
          {data.investigations.map((i) => (
            <Link className="row" key={i.id} to={room(run, i.id)}>
              {i.title}
              <span className="chip">{i.status}</span>
            </Link>
          ))}
          {!data.investigations.length && (
            <p>No investigations in this revision.</p>
          )}
        </div>
      )}
    </>
  );
}
interface Event {
  seq: number;
  repo: string;
  run: string;
  case_id: string;
  kind: string;
  value: { reviewer?: string; recorded_at?: string };
}
export function Activity() {
  const [params, set] = useSearchParams(),
    before = params.get("before");
  const { data, error } = useRead<Event[]>(
    "/api/workspace/activity/all?limit=30" +
      (before ? "&before=" + enc(before) : ""),
  );
  return (
    <>
      <small>Work / Activity</small>
      <h1>Review activity</h1>
      {data ? (
        <>
          <div className="rows">
            {data.map((e) => (
              <Link key={e.seq} className="row" to={room(e.run, e.case_id)}>
                <span>
                  <strong>{e.kind.replace("_", " ")}</strong>
                  <small>
                    {e.repo} · {e.value.reviewer} · {e.value.recorded_at}
                  </small>
                </span>
              </Link>
            ))}
            {!data.length && <p>No recorded activity.</p>}
          </div>
          {data.length === 30 && (
            <button
              onClick={() => set({ before: String(data[data.length - 1].seq) })}
            >
              Older activity
            </button>
          )}
        </>
      ) : (
        <p>{error || "Loading activity…"}</p>
      )}
    </>
  );
}
