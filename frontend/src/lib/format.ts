/** Pure presentation helpers. Import-free so node --test can load them directly. */

export const LEVELS = ["error", "warning", "note"] as const;

export function shortSha(value: string | null | undefined, n = 8): string {
  return value ? value.slice(0, n) : "—";
}

/** "awaiting_evidence" -> "Awaiting evidence" */
export function humanize(value: string | null | undefined): string {
  if (!value) return "Not recorded";
  const text = value.replace(/[_-]+/g, " ").trim();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Rank SARIF levels for sorting; unknown values sort last. */
export function levelRank(level: string | null | undefined): number {
  const i = LEVELS.indexOf((level || "") as (typeof LEVELS)[number]);
  return i < 0 ? LEVELS.length : i;
}

/** Scanner priority label. Never claims a human-confirmed severity. */
export function levelLabel(level: string | null | undefined): string {
  if (!level || level === "unknown") return "Unknown";
  return humanize(level);
}

/**
 * Backend timestamps arrive as ISO with offset ("2026-12-11T20:41:47+00:00")
 * or SQLite CURRENT_TIMESTAMP in UTC without a zone ("2026-12-11 20:41:47").
 */
export function parseTime(
  value: string | number | null | undefined,
): Date | undefined {
  if (value === null || value === undefined || value === "") return;
  if (typeof value === "number")
    return new Date(value > 1e12 ? value : value * 1000);
  const text = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value)
    ? value.replace(" ", "T") + "Z"
    : value;
  const date = new Date(text);
  return Number.isNaN(date.getTime()) ? undefined : date;
}

export function formatTime(value: string | number | null | undefined): string {
  const date = parseTime(value);
  if (!date) return "Time not recorded";
  return date.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export function relativeTime(
  value: string | number | null | undefined,
  now = Date.now(),
): string {
  const date = parseTime(value);
  if (!date) return "time not recorded";
  const seconds = Math.round((now - date.getTime()) / 1000);
  if (seconds < 0) return "in the future";
  if (seconds < 60) return "just now";
  const units: [number, string][] = [
    [60, "minute"],
    [3600, "hour"],
    [86400, "day"],
    [2592000, "month"],
  ];
  let picked: [number, string] = units[0];
  for (const u of units) if (seconds >= u[0]) picked = u;
  const n = Math.floor(seconds / picked[0]);
  return `${n} ${picked[1]}${n === 1 ? "" : "s"} ago`;
}

/** Only show a duration when the backend measured one. */
export function formatDuration(ms: unknown): string | undefined {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return;
  if (ms < 1) return "<1 ms";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(ms < 10000 ? 2 : 1)} s`;
}

export function plural(n: number, word: string, many = word + "s"): string {
  return `${n.toLocaleString("en")} ${n === 1 ? word : many}`;
}

/** Keep the file name and its parent visible: "src/a/b/C.java" -> "…/b/C.java". */
export function shortPath(path: string | null | undefined, keep = 2): string {
  if (!path) return "";
  const parts = path.split("/");
  return parts.length <= keep ? path : "…/" + parts.slice(-keep).join("/");
}

/** Split "owner/name" safely. */
export function splitRepo(repo: string): { owner: string; name: string } {
  const i = repo.indexOf("/");
  return i < 0
    ? { owner: "", name: repo }
    : { owner: repo.slice(0, i), name: repo.slice(i + 1) };
}

export type Tone = "neutral" | "accent" | "warn" | "error" | "ok" | "muted";

/**
 * Tone for lifecycle, job, receipt and integration states. Green ("ok") is
 * reserved for independently verified data (source bytes) and is never
 * returned here: a complete receipt or a passing pipeline is recorded, not verified.
 */
export function statusTone(status: string | null | undefined): Tone {
  switch (status) {
    case "complete":
    case "success":
    case "captured":
    case "published":
    case "found":
    case "allow":
      return "neutral";
    case "review_ready":
      return "accent";
    case "incomplete":
    case "awaiting_evidence":
    case "interrupted":
    case "timed_out":
    case "insufficient_evidence":
    case "review":
    case "deferred":
    case "in_progress":
    case "queued":
    case "running":
    case "selected_scope_only":
      return "warn";
    case "failed":
    case "failure":
    case "deny":
    case "cancelled":
    case "missing":
    case "invalid":
    case "interface_unspecified":
      return "error";
    case "investigating":
    case "open":
    case "confirmed":
      return "accent";
    case "reviewed":
    case "dismissed":
      return "neutral";
    default:
      return "muted";
  }
}

/** Short explanation for machine states, sourced from backend semantics. */
export const STATE_NOTES: Record<string, string> = {
  operator_profile_only:
    "Accepted only in a separate operator fixture profile. Not executed for this job and no live connection is implied.",
  interface_unspecified:
    "No repository or interface contract exists yet. Blocked until one is specified.",
  not_requested: "This job did not request the companion tool.",
  selected_scope_only:
    "Restricted scanner ran on selected tracked files only; repository-wide coverage is not established.",
  incomplete:
    "The scanner receipt reports a diagnostic or missing artifact. Absence of findings is not evidence of absence.",
  complete: "Base and head artifacts were read without recorded diagnostics.",
  not_assessed: "Applicability to this code has not been assessed.",
  scanner_reported_not_verified:
    "Identifiers come from scanner rule metadata and are not verified.",
  catalog_lookup_not_applicability:
    "Catalog entries were found for scanner-reported identifiers. This is not an applicability verdict.",
  insufficient_evidence:
    "Recorded evidence cannot answer the requirement question yet.",
  not_routed: "No source tool is routed for this observation family.",
  historical_local_admission:
    "Historical local admissions. Not a live status from the code host.",
  relation_index_unavailable:
    "The catalog snapshot has no relation index for this kind.",
  not_in_snapshot: "The current catalog snapshot does not include this source.",
};
