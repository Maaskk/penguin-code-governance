/** URL and grouping helpers. Import-free for node tests. */

/** Inbox filters the backend actually supports (deploy/integration.py all_work). */
export const INBOX_FILTERS = ["q", "status", "owner"] as const;
export const INBOX_SNAPSHOT = [
  "offset",
  "through_event",
  "through_report",
] as const;
export const INBOX_PAGE = 25;

/** Build the inbox API query from page URL params. Unsupported params are dropped, not faked. */
export function inboxQuery(params: URLSearchParams): string {
  const query = new URLSearchParams();
  for (const k of [...INBOX_FILTERS, ...INBOX_SNAPSHOT]) {
    const v = params.get(k);
    if (v) query.set(k, v);
  }
  query.set("limit", String(INBOX_PAGE));
  return query.toString();
}

/** Changing a filter restarts paging and drops the frozen snapshot. */
export function withFilter(
  params: URLSearchParams,
  key: string,
  value: string,
): URLSearchParams {
  const next = new URLSearchParams(params);
  for (const k of INBOX_SNAPSHOT) next.delete(k);
  next.delete("selected");
  if (value) next.set(key, value);
  else next.delete(key);
  return next;
}

/** Paging keeps the snapshot so rows do not shift while new events arrive. */
export function withPage(
  params: URLSearchParams,
  offset: number,
  snapshot: { through_event: number; through_report: number },
): URLSearchParams {
  const next = new URLSearchParams(params);
  next.set("offset", String(Math.max(0, offset)));
  next.set("through_event", String(snapshot.through_event));
  next.set("through_report", String(snapshot.through_report));
  next.delete("selected");
  return next;
}

export interface RunLike {
  id: string;
  repo: string;
  commit: string;
  findings: number;
  title: string;
}
export interface RepoGroup<R extends RunLike> {
  repo: string;
  runs: R[];
  revisions: number;
  observations: number;
}

/** Group authorized runs by repository, preserving server order (newest first). */
export function groupByRepo<R extends RunLike>(runs: R[]): RepoGroup<R>[] {
  const groups = new Map<string, R[]>();
  for (const run of runs) {
    const list = groups.get(run.repo);
    if (list) list.push(run);
    else groups.set(run.repo, [run]);
  }
  return [...groups].map(([repo, list]) => ({
    repo,
    runs: list,
    revisions: new Set(list.map((r) => r.commit)).size,
    observations: list.reduce((n, r) => n + r.findings, 0),
  }));
}

export const enc = encodeURIComponent;
export const roomPath = (run: string, id: string) =>
  `/runs/${enc(run)}/cases/${enc(id)}`;
export const runPath = (run: string, tab?: string) =>
  `/runs/${enc(run)}${tab ? "?tab=" + enc(tab) : ""}`;
export const jobPath = (run: string, job: string) =>
  `/runs/${enc(run)}/jobs/${enc(job)}`;
export const repoPath = (repo: string) =>
  `/repositories/${repo.split("/").map(enc).join("/")}`;
