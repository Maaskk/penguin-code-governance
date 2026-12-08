import { useEffect, useState } from "react";

export const enc = encodeURIComponent;
export interface Run {
  id: string;
  repo: string;
  commit: string;
  title: string;
  findings: number;
}
export interface Ticket {
  id: string;
  title: string;
  owner: string | null;
  status: string;
  version: number;
  priority?: string;
  proposed_severity?: string;
}
export interface Row extends Ticket {
  repo: string;
  run: string;
  commit: string;
}
export interface Page {
  items: Row[];
  total: number;
  snapshot: { through_event: number; through_report: number };
}
export interface Observation {
  tool: string;
  rule: string;
  file: string;
  line: number;
  message: string;
  severity: string;
  raw_severity?: string | null;
  source_ref?: string;
}
export interface Investigation extends Ticket {
  evidence: Observation[];
  history: { kind: string; version: number; value: Record<string, unknown> }[];
  decision?: { priority: string; status: string };
  description?: string;
  asvs_topic?: string;
  asvs_assessment?: {
    status: string;
    question: string;
    evidence_refs?: string[];
  };
  evidence_requests?: { version: number; text: string; resolved: boolean }[];
}
export interface Workspace {
  repo: string;
  commit: string;
  can_review: boolean;
  user: string;
  investigations: Investigation[];
  coverage?: Record<string, unknown>;
  tools: Record<string, unknown>;
}
export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: "same-origin",
    cache: "no-store",
    ...init,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    const detail = body?.detail;
    throw new Error(
      res.status +
        " · " +
        (typeof detail === "string"
          ? detail
          : detail?.message
            ? detail.message + " (version " + detail.version + ")"
            : res.statusText),
    );
  }
  return res.json();
}
export function useRead<T>(path: string, revision = 0) {
  const key = path + "#" + revision;
  const [state, set] = useState<{ key: string; data?: T; error?: string }>({
    key: "",
  });
  useEffect(() => {
    const controller = new AbortController();
    api<T>(path, { signal: controller.signal })
      .then((data) => {
        if (!controller.signal.aborted) set({ key, data });
      })
      .catch((e) => {
        if (!controller.signal.aborted) set({ key, error: String(e.message) });
      });
    return () => controller.abort();
  }, [path, key]);
  return state.key === key ? state : { key };
}
export function room(run: string, id: string) {
  return "/runs/" + enc(run) + "/cases/" + enc(id);
}
