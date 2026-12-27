import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, TIMEOUT } from "./errors";
import type { RunSummary, Workspace } from "./types";

export { ApiError };
const TIMEOUT_MS = 20000;

/**
 * Same-origin request. The browser manages the session cookie or Basic credential.
 */
export async function request<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const timeout = AbortSignal.timeout(
    path === "/api/operations/github.advice"
      ? 70000
      : path.startsWith("/api/operations/github.project?")
        ? 45000
        : TIMEOUT_MS,
  );
  const signal = init.signal
    ? AbortSignal.any([init.signal, timeout])
    : timeout;
  let res: Response;
  try {
    res = await fetch(path, {
      credentials: "same-origin",
      cache: "no-store",
      ...init,
      signal,
    });
  } catch (e) {
    if (init.signal?.aborted) throw e;
    throw new ApiError(
      TIMEOUT,
      timeout.aborted ? "Request timed out" : "Network error",
    );
  }
  if (!res.ok) {
    if (
      res.status === 401 &&
      res.headers.get("X-Penguin-Session-Mode") === "cookie" &&
      (path.startsWith("/api/workspace/") ||
        path === "/api/runs?limit=100&offset=0") &&
      typeof window !== "undefined" &&
      window.location.pathname.startsWith(import.meta.env.BASE_URL)
    ) {
      const relative =
        "/" + window.location.pathname.slice(import.meta.env.BASE_URL.length);
      if (!relative.startsWith("/login")) {
        window.location.replace(
          import.meta.env.BASE_URL +
            "login?" +
            new URLSearchParams({
              reason: "expired",
              return_to: relative + window.location.search,
            }),
        );
      }
    }

    const text = await res.text().catch(() => "");
    let detail: unknown = text;
    try {
      detail = JSON.parse(text).detail ?? text;
    } catch {
      /* plain-text body, e.g. "Access denied" from the auth middleware */
    }
    throw new ApiError(res.status, detail, res.statusText);
  }
  return res.json() as Promise<T>;
}

export function post<T>(
  path: string,
  body: unknown,
  headers: Record<string, string> = {},
  query = "",
): Promise<T> {
  return request<T>(path + query, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

export interface Resource<T> {
  data?: T;
  error?: ApiError;
  loading: boolean;
  reload: () => void;
}

/**
 * Read a resource; a new path aborts the obsolete request so stale responses
 * never overwrite newer state. Passing null skips the read.
 */
export function useResource<T>(path: string | null): Resource<T> {
  const [tick, setTick] = useState(0);
  const [state, setState] = useState<{
    key: string;
    data?: T;
    error?: ApiError;
  }>({ key: "" });
  const key = path === null ? "" : path + "#" + tick;
  useEffect(() => {
    if (path === null) return;
    const controller = new AbortController();
    request<T>(path, { signal: controller.signal }).then(
      (data) => !controller.signal.aborted && setState({ key, data }),
      (e) =>
        !controller.signal.aborted &&
        setState({
          key,
          error: e instanceof ApiError ? e : new ApiError(TIMEOUT, String(e)),
        }),
    );
    return () => controller.abort();
  }, [path, key]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  const current = state.key === key;
  return {
    data: current ? state.data : undefined,
    error: current ? state.error : undefined,
    loading: path !== null && !current,
    reload,
  };
}

/** Keep showing the previous data while a refresh is in flight (avoids layout flashes). */
export function useSticky<T>(
  value: T | undefined,
  reset: unknown,
): T | undefined {
  const ref = useRef<{ value?: T; reset: unknown }>({ reset });
  if (ref.current.reset !== reset) ref.current = { reset };
  if (value !== undefined) ref.current.value = value;
  return ref.current.value;
}

const RUN_PAGE = 100;
const RUN_PAGES = 10;
export interface AllRuns {
  runs: RunSummary[];
  truncated: boolean;
}

let runsPromise: Promise<AllRuns> | undefined;
let runsAt = 0;
/**
 * GET /api/runs has no repository filter or total. Repository grouping and
 * scan history page through at most 1000 authorized runs and say so.
 */
export function loadAllRuns(force = false): Promise<AllRuns> {
  if (!runsPromise || force || Date.now() - runsAt > 30000) {
    runsAt = Date.now();
    runsPromise = (async () => {
      const runs: RunSummary[] = [];
      for (let page = 0; page < RUN_PAGES; page++) {
        const rows = await request<RunSummary[]>(
          `/api/runs?limit=${RUN_PAGE}&offset=${page * RUN_PAGE}`,
        );
        runs.push(...rows);
        if (rows.length < RUN_PAGE) return { runs, truncated: false };
      }
      return { runs, truncated: true };
    })();
    runsPromise.catch(() => (runsPromise = undefined));
  }
  return runsPromise;
}

export function useAllRuns(): Resource<AllRuns> {
  const [tick, setTick] = useState(0);
  const [state, setState] = useState<{
    tick: number;
    data?: AllRuns;
    error?: ApiError;
  }>({ tick: -1 });
  useEffect(() => {
    let live = true;
    loadAllRuns(tick > 0).then(
      (data) => live && setState({ tick, data }),
      (e) =>
        live &&
        setState({
          tick,
          error: e instanceof ApiError ? e : new ApiError(TIMEOUT, String(e)),
        }),
    );
    return () => {
      live = false;
    };
  }, [tick]);
  return {
    data: state.data,
    error: state.error,
    loading: state.tick !== tick,
    reload: () => setTick((t) => t + 1),
  };
}

/** Short-lived, de-duplicated workspace reads for list enrichment (immutable scanner fields only). */
const workspaces = new Map<
  string,
  { at: number; promise: Promise<Workspace> }
>();
export function loadWorkspace(run: string): Promise<Workspace> {
  const hit = workspaces.get(run);
  if (hit && Date.now() - hit.at < 15000) return hit.promise;
  const promise = request<Workspace>(
    "/api/workspace/" + encodeURIComponent(run),
  );
  workspaces.set(run, { at: Date.now(), promise });
  promise.catch(() => workspaces.delete(run));
  return promise;
}
export function forgetWorkspace(run: string) {
  workspaces.delete(run);
}

export interface Identity {
  user: string;
  canReview: boolean;
}
let identityPromise: Promise<Identity> | undefined;
export function loadIdentity(): Promise<Identity> {
  identityPromise ??= request<{ user: string; can_review: boolean }>(
    "/api/workspace/context/me",
  ).then(({ user, can_review }) => ({ user, canReview: can_review }));
  identityPromise.catch(() => (identityPromise = undefined));
  return identityPromise;
}
export function useIdentity() {
  const [state, set] = useState<{
    done: boolean;
    value?: Identity | null;
    error?: ApiError;
  }>({ done: false });
  useEffect(() => {
    let live = true;
    loadIdentity().then(
      (value) => live && set({ done: true, value }),
      (e) =>
        live &&
        set({ done: true, error: e instanceof ApiError ? e : undefined }),
    );
    return () => {
      live = false;
    };
  }, []);
  return state;
}
