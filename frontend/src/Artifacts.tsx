import { useState } from "react";
import { Link } from "react-router-dom";
import { room, useRead, type Workspace } from "./api";

type Hosted = {
  digest: string;
  publisher: string;
  recorded_at: string;
  receipt: {
    payload: {
      provider: string;
      model: string;
      selected_action: string;
      status: string;
      tool_executions: number;
      usage: {
        prompt_tokens: number;
        completion_tokens: number;
        total_tokens: number;
      };
      events: unknown[];
    };
  };
};
type Control = {
  associations: {
    case_id: string;
    relationship: string;
    claim_subject: boolean;
  }[];
  id: string;
  version: number;
  publisher: string;
  result: { mode: string; A1: unknown; A2: unknown; A3: unknown; A4: unknown };
};
const roles = [
  ["A1", "Scanner coverage"],
  ["A2", "Observation grouping"],
  ["A3", "Claim assessment"],
  ["A4", "ASVS mapping"],
] as const;
export function Studio({ path, run }: { path: string; run: string }) {
  const controls = useRead<Control[]>(path + "/executions?history=true");
  const [offset, setOffset] = useState(0);
  const hosted = useRead<Hosted[]>(
    path + "/hosted-claims?limit=25&offset=" + offset,
  );
  return (
    <>
      <h2>Deterministic executions</h2>
      {controls.data?.length ? (
        controls.data.map((r) => (
          <article className="panel" key={r.id + ":" + r.version}>
            <h3>
              {r.id} · v{r.version}
            </h3>
            <small>
              {r.result.mode} · Published by {r.publisher}
            </small>
            {r.associations.map((a) => (
              <p key={a.case_id}>
                <Link to={room(run, a.case_id)}>Open linked investigation</Link>{" "}
                · exact scanner observation
                {a.claim_subject ? " · claim subject bound" : ""}
              </p>
            ))}
            {roles.map(([key, title]) => (
              <details key={key}>
                <summary>
                  {key} · {title}
                </summary>
                <pre>{JSON.stringify(r.result[key], null, 2)}</pre>
              </details>
            ))}
          </article>
        ))
      ) : (
        <p>
          {controls.error ||
            (controls.data
              ? "No deterministic executions published."
              : "Loading executions…")}
        </p>
      )}
      <h2>Hosted A3 decisions</h2>
      {hosted.data?.length ? (
        hosted.data.map((r) => {
          const p = r.receipt.payload;
          return (
            <article className="panel" key={r.digest}>
              <h3>
                {p.selected_action} · {p.status}
              </h3>
              <small>
                {p.provider} / {p.model} · {r.recorded_at}
              </small>
              <p>
                {p.usage.prompt_tokens} input + {p.usage.completion_tokens}{" "}
                output = {p.usage.total_tokens} tokens · {p.tool_executions}{" "}
                tools
              </p>
              <details>
                <summary>Recorded event order</summary>
                <ol>
                  {p.events.map((e, i) => (
                    <li key={i}>
                      <pre>{JSON.stringify(e)}</pre>
                    </li>
                  ))}
                </ol>
              </details>
              <small>
                Publisher {r.publisher} · {r.digest}
              </small>
            </article>
          );
        })
      ) : (
        <p>
          {hosted.error ||
            (hosted.data
              ? "No hosted receipts on this page."
              : "Loading hosted receipts…")}
        </p>
      )}
      <footer>
        <button disabled={!offset} onClick={() => setOffset(offset - 25)}>
          Previous receipts
        </button>
        <button
          disabled={hosted.data?.length !== 25}
          onClick={() => setOffset(offset + 25)}
        >
          Next receipts
        </button>
      </footer>
    </>
  );
}
type Attempt = {
  version: number;
  recorded_at: string;
  receipt: {
    id: number;
    attempt: number;
    status: string;
    conclusion: string | null;
    repo: string;
    commit: string;
  };
};
export function Pipelines({ path }: { path: string }) {
  const { data, error } = useRead<Attempt[]>(path + "/pipelines");
  return (
    <>
      <h2>Pipeline attempt history</h2>
      {data?.map((r) => (
        <div
          className="row"
          key={[r.receipt.id, r.receipt.attempt, r.version].join("/")}
        >
          <span>
            <strong>
              Run {r.receipt.id} · attempt {r.receipt.attempt}
            </strong>
            <small>
              {r.receipt.commit} · receipt v{r.version} · {r.recorded_at}
            </small>
            {/^[\w.-]+\/[\w.-]+$/.test(r.receipt.repo) && (
              <a
                href={
                  "https://github.com/" +
                  r.receipt.repo +
                  "/actions/runs/" +
                  r.receipt.id +
                  "/attempts/" +
                  r.receipt.attempt
                }
              >
                Open GitHub attempt ↗
              </a>
            )}
          </span>
          <span className="chip">
            {r.receipt.conclusion || r.receipt.status}
          </span>
        </div>
      ))}
      {!data?.length && (
        <p>
          {error ||
            (data ? "No attempt receipts published." : "Loading pipeline…")}
        </p>
      )}
      <p>Release policy · Not configured</p>
    </>
  );
}
export function Evidence({ run, data }: { run: string; data: Workspace }) {
  const [filter, set] = useState("");
  const rows = data.investigations
    .flatMap((item) =>
      item.evidence.map((obs, index) => ({ item, obs, index })),
    )
    .filter(({ obs }) =>
      [obs.file, obs.rule, obs.tool, obs.source_ref]
        .join(" ")
        .toLowerCase()
        .includes(filter.toLowerCase()),
    );
  return (
    <>
      <label>
        Filter observations
        <input
          type="search"
          value={filter}
          onChange={(e) => set(e.target.value)}
        />
      </label>
      <h2>{rows.length} observations</h2>
      <section className="rows">
        {rows.map(({ item, obs, index }) => (
          <Link
            className="row"
            key={item.id + ":" + index}
            to={room(run, item.id) + "?observation=" + index}
          >
            <span>
              <strong>
                {obs.tool} · {obs.rule}
              </strong>
              <small>
                {obs.file}:{obs.line} ·{" "}
                {obs.source_ref || "Artifact reference unavailable"}
              </small>
            </span>
            <span className="chip">{obs.severity}</span>
          </Link>
        ))}
        {!rows.length && <p>No matching observations.</p>}
      </section>
    </>
  );
}
type Metric = { n: number; tp: number; tn: number; fp: number; fn: number };
type Research = {
  revision: string;
  sha256: string;
  cohorts: Record<string, Record<string, Metric>>;
};
function ratio(n: number, d: number) {
  return d ? ((100 * n) / d).toFixed(1) + "%" : "Undefined";
}
export function ResearchLab({ path }: { path: string }) {
  const { data, error } = useRead<Research>(path + "/research");
  if (!data) return <p>{error || "Loading research artifacts…"}</p>;
  return (
    <>
      <h2>Configuration-aware Java analysis</h2>
      <p>Public OWASP Benchmark · Development cohort · File-level evaluation</p>
      <small>
        Revision {data.revision} · Artifact SHA-256 {data.sha256}
      </small>
      {Object.entries(data.cohorts).map(([name, methods]) => (
        <section key={name}>
          <h3>{name.replaceAll("_", " ")}</h3>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[
                    "Method",
                    "Files",
                    "TP",
                    "TN",
                    "FP",
                    "FN",
                    "Precision",
                    "Recall",
                    "F1",
                  ].map((h) => (
                    <th key={h}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {Object.entries(methods).map(([method, m]) => (
                  <tr key={method}>
                    <th>{method}</th>
                    {[
                      m.n,
                      m.tp,
                      m.tn,
                      m.fp,
                      m.fn,
                      ratio(m.tp, m.tp + m.fp),
                      ratio(m.tp, m.tp + m.fn),
                      ratio(2 * m.tp, 2 * m.tp + m.fp + m.fn),
                    ].map((v, i) => (
                      <td key={i}>{v}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ))}
    </>
  );
}
