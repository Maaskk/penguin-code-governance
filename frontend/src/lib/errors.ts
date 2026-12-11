/** HTTP failure with the backend's status and detail preserved. Import-free for node tests. */
export class ApiError extends Error {
  status: number;
  detail: unknown;
  constructor(status: number, detail: unknown, statusText = "") {
    super(String(status) + " " + detailText(detail, statusText));
    this.status = status;
    this.detail = detail;
  }
  /** Current server version from a 409 body, when the backend reports it. */
  get currentVersion(): number | undefined {
    const d = this.detail as { version?: unknown } | undefined;
    return d && typeof d === "object" && typeof d.version === "number"
      ? d.version
      : undefined;
  }
}

/** Status 0 is used for network failures and timeouts. */
export const TIMEOUT = 0;

export function detailText(detail: unknown, fallback = ""): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail))
    return detail
      .map((d) =>
        d && typeof d === "object" && "msg" in d
          ? String((d as { msg: unknown }).msg)
          : String(d),
      )
      .join("; ");
  if (detail && typeof detail === "object" && "message" in detail)
    return String((detail as { message: unknown }).message);
  return fallback;
}

export interface Explanation {
  title: string;
  body: string;
  tone: "neutral" | "warn" | "error";
}

/**
 * Translate a failure into honest reviewer-facing language. 404 deliberately
 * does not distinguish "missing" from "outside your repository scope", matching
 * the server, which conceals unauthorized records.
 */
export function explain(
  status: number,
  detail: unknown = "",
  context = "this page",
): Explanation {
  const said = detailText(detail);
  switch (status) {
    case TIMEOUT:
      return {
        title: "No response",
        body: "The request timed out or the network failed. Nothing was saved by this attempt; retry when the service responds.",
        tone: "error",
      };
    case 401:
      return {
        title: "Sign-in required",
        body: "Your session is not authenticated. Reload the page to sign in with your named account.",
        tone: "warn",
      };
    case 403:
      return {
        title: "Not permitted",
        body:
          (said || "Your account cannot perform this action.") +
          " Access is enforced by the server for your role.",
        tone: "warn",
      };
    case 404:
      return {
        title: "Not found",
        body: `The record for ${context} does not exist or is outside your repository scope.`,
        tone: "neutral",
      };
    case 409:
      return {
        title: "Changed by someone else",
        body:
          (said || "The record changed.") +
          " Your draft is kept. Review the latest history, then save again.",
        tone: "warn",
      };
    case 422:
      return {
        title: "Not accepted",
        body: said || "The server rejected the submitted values.",
        tone: "warn",
      };
    case 429:
      return {
        title: "Queue full",
        body: said || "Too many requests are waiting. Try again later.",
        tone: "warn",
      };
    case 503:
      return {
        title: "Unavailable",
        body: said || "This data source is unavailable on the server.",
        tone: "neutral",
      };
    default:
      return {
        title: "Request failed",
        body: (said || "Unexpected server response") + ` (HTTP ${status}).`,
        tone: "error",
      };
  }
}
