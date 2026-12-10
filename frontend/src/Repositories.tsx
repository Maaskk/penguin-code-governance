import { Link, useSearchParams } from "react-router-dom";
import { enc, useRead } from "./api";
export function Repositories() {
  const [params, set] = useSearchParams(),
    q = params.get("q") || "",
    offset = Number(params.get("offset") || 0);
  const { data, error } = useRead<{
    items: { repo: string; runs: number }[];
    has_more: boolean;
  }>("/api/workspace/repositories/all?q=" + enc(q) + "&offset=" + offset);
  return (
    <>
      <small>Security / Repositories</small>
      <h1>Repositories</h1>
      <label>
        Find a repository
        <input
          type="search"
          value={q}
          maxLength={160}
          onChange={(e) => set({ q: e.target.value }, { replace: true })}
        />
      </label>
      <h2>Published scans by repository</h2>
      {data ? (
        <>
          <div className="rows">
            {data.items.map((r) => (
              <Link
                className="row"
                key={r.repo}
                to={"/scans?repo=" + enc(r.repo)}
              >
                <strong>{r.repo}</strong>
                <span className="chip">{r.runs} scans</span>
              </Link>
            ))}
            {!data.items.length && <p>No matching repositories.</p>}
          </div>
          <footer>
            <button
              disabled={!offset}
              onClick={() =>
                set({ q, offset: String(Math.max(0, offset - 25)) })
              }
            >
              Previous
            </button>
            <button
              disabled={!data.has_more}
              onClick={() => set({ q, offset: String(offset + 25) })}
            >
              Next
            </button>
          </footer>
        </>
      ) : (
        <p>{error || "Loading repositories…"}</p>
      )}
    </>
  );
}
export function Settings() {
  const { data, error } = useRead<{ user: string; can_review: boolean }>(
    "/api/workspace/context/me",
  );
  return (
    <>
      <small>Administration / Access</small>
      <h1>Workspace access</h1>
      {data ? (
        <section className="panel">
          <h2>{data.user}</h2>
          <p>{data.can_review ? "Reviewer" : "Read-only viewer"}</p>
          <Link to="/repositories">View accessible repositories</Link>
        </section>
      ) : (
        <p>{error || "Loading account…"}</p>
      )}
    </>
  );
}
