import { Link, useSearchParams } from "react-router-dom";
import { useRead, room, type Page } from "./api";
export function Queue() {
  const [params, update] = useSearchParams();
  const query = new URLSearchParams();
  for (const k of [
    "q",
    "owner",
    "status",
    "priority",
    "offset",
    "through_event",
    "through_report",
  ])
    if (params.get(k)) query.set(k, params.get(k)!);
  query.set("limit", "25");
  const { data, error } = useRead<Page>("/api/workspace/inbox/all?" + query);
  function filter(key: string, value: string) {
    const next = new URLSearchParams(params);
    for (const k of ["offset", "through_event", "through_report"])
      next.delete(k);
    if (value) next.set(key, value);
    else next.delete(key);
    update(next, { replace: true });
  }
  function page(offset: number) {
    if (!data) return;
    const next = new URLSearchParams(params);
    next.set("offset", String(offset));
    for (const [k, v] of Object.entries(data.snapshot)) next.set(k, String(v));
    update(next);
  }
  const offset = Number(params.get("offset") || 0);
  return (
    <>
      <header className="queue-heading">
        <h1>Investigation inbox</h1>
        <p className="muted">Review scanner findings and engineer reports across authorized repositories.</p>
      </header>
      <section className="filters">
        <label>
          Suggested severity
          <select
            value={params.get("priority") || ""}
            onChange={(e) => filter("priority", e.target.value)}
          >
            <option value="">All severities</option>
            <option>error</option>
            <option>warning</option>
            <option>note</option>
          </select>
        </label>
        <label>
          Row density
          <select
            value={params.get("density") || "standard"}
            onChange={(e) => filter("density", e.target.value)}
          >
            <option value="standard">Standard</option>
            <option value="compact">Compact</option>
          </select>
        </label>
        <label>
          Search
          <input
            type="search"
            maxLength={160}
            value={params.get("q") || ""}
            onChange={(e) => filter("q", e.target.value)}
          />
        </label>
        <label>
          Status
          <select
            value={params.get("status") || ""}
            onChange={(e) => filter("status", e.target.value)}
          >
            {["", "open", "investigating", "awaiting_evidence", "reviewed"].map(
              (s) => (
                <option key={s} value={s}>
                  {s.replace("_", " ") || "All statuses"}
                </option>
              ),
            )}
          </select>
        </label>
        <label>
          Owner
          <select
            value={params.get("owner") || ""}
            onChange={(e) => filter("owner", e.target.value)}
          >
            <option value="">Everyone</option>
            <option value="me">Assigned to me</option>
          </select>
        </label>
      </section>
      {data ? (
        <>
          <div className="queue-summary"><h2>{data.total} investigations</h2><small>Showing {data.items.length ? offset + 1 : 0}–{offset + data.items.length} of {data.total}</small></div>
          <section
            className={
              "rows investigation-list " + (params.get("density") === "compact" ? "compact" : "")
            }
            aria-label="Investigation results"
            onKeyDown={(e) => {
              if (!["ArrowUp", "ArrowDown"].includes(e.key)) return;
              const links = Array.from(e.currentTarget.querySelectorAll("a"));
              const i = links.indexOf(
                document.activeElement as HTMLAnchorElement,
              );
              e.preventDefault();
              links[
                Math.min(
                  links.length - 1,
                  Math.max(0, i + (e.key === "ArrowDown" ? 1 : -1)),
                )
              ]?.focus();
            }}
          >
            {data.items.map((x) => (
              <Link
                className="row"
                key={x.run + "/" + x.id}
                to={room(x.run, x.id)}
              >
                <span className={"queue-severity sev-" + (x.priority || x.proposed_severity || "unknown")} aria-hidden="true">
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6"><path d="M10 3 17 7v6l-7 4-7-4V7z M10 7v4 M10 13h.01" strokeLinecap="round"/></svg>
                </span>
                <span>
                  <strong>{x.title}</strong>
                  <small>
                    {x.repo} · {x.commit.slice(0, 8)} ·{" "}
                    {x.owner || "Unassigned"}
                  </small>
                </span>
                <span className={"suggestion severity-label sev-" + (x.priority || x.proposed_severity || "unknown")}>
                  {x.priority || x.proposed_severity || "Unknown severity"}
                </span>
                <span className="chip">{x.status.replace("_", " ")}</span>
              </Link>
            ))}
            {!data.items.length && (
              <p>No investigations match these filters.</p>
            )}
          </section>
          <footer>
            <button
              disabled={!offset}
              onClick={() => page(Math.max(0, offset - 25))}
            >
              Previous
            </button>
            <button
              disabled={offset + 25 >= data.total}
              onClick={() => page(offset + 25)}
            >
              Next
            </button>
          </footer>
        </>
      ) : (
        <p role="status">{error || "Loading investigations…"}</p>
      )}
    </>
  );
}
