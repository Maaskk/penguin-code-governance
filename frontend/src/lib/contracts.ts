export type Availability =
  | "available"
  | "blocked"
  | "not_configured"
  | "permission_denied"
  | "unknown";
export type ExecState =
  | "not_requested"
  | "queued"
  | "running"
  | "complete"
  | "incomplete"
  | "failed"
  | "interrupted"
  | "cancelled"
  | "uncertain";

export interface Operation {
  id: OpId;
  title: string;
  input: string;
  response: string;
  permission: string;
}

export const OPERATIONS = {
  "enrollments.list": {
    title: "List enrollments",
    input: "authenticated scope, page, filter",
    response:
      "opaque repo ID, display name, approved revision pairs, readiness, permissions",
    permission: "viewer (scoped)",
  },
  "enrollments.request": {
    title: "Request repository enrollment",
    input: "approved SCM repository identity, request context",
    response:
      "pending approval or scoped approved ID — never an arbitrary clone",
    permission: "reviewer; operator approval",
  },
  "audit.preflight": {
    title: "Get capabilities / preflight",
    input: "repo ID, revision pair ID, profile, optional tool IDs, inference",
    response:
      "versioned capability set, eligible tools + reasons, budget, expires_at, worker health",
    permission: "reviewer (scoped)",
  },
  "audit.startFresh": {
    title: "Start fresh audit",
    input: "preflight ID, selection, consent, Idempotency-Key",
    response:
      "new attempt/job ID or explicit duplicate, immutable scope, queued",
    permission: "reviewer (scoped)",
  },
  "tools.status": {
    title: "Tool status",
    input: "tool ID, optional repo/job scope",
    response:
      "version, configured, ready, eligible, last_check, reason, allowed_actions",
    permission: "viewer",
  },
  "tools.operation": {
    title: "Tool operation",
    input:
      "allowed operation ID, approved scope/artifact ID, version, Idempotency-Key",
    response: "operation ID/state, sanitized receipt, output links",
    permission: "reviewer; tool-specific",
  },
  "tools.history": {
    title: "Tool operation history",
    input: "tool ID, cursor",
    response:
      "operation rows: id, state, scope, started/finished, receipt digest",
    permission: "viewer",
  },
  "connections.get": {
    title: "External connection",
    input: "operator-approved connection ID",
    response: "base URL label, credential present (bool), last test, version",
    permission: "operator to change; viewer to read",
  },
  "dojo.mapping": {
    title: "DefectDojo product / engagement / test mapping",
    input: "connection ID, repo ID",
    response: "product type, product, engagements, tests with external IDs",
    permission: "viewer",
  },
  "dojo.reports": {
    title: "Eligible PMD reports",
    input: "approved DefectDojo mapping",
    response: "completed PMD reports in the mapped repository",
    permission: "viewer (scoped)",
  },
  "service.operations": {
    title: "Integration receipts",
    input: "integration kind and page offset",
    response: "scoped publication and synchronization receipts",
    permission: "viewer (scoped)",
  },
  "dojo.publish": {
    title: "DefectDojo import / reimport",
    input:
      "sealed report ID, mapped test ID, preview hash, version, confirmation",
    response:
      "durable outbox op, target IDs, readback counts, confirmed|uncertain, close_old_findings=false",
    permission: "reviewer + publish grant",
  },
  "dojo.findings": {
    title: "DefectDojo findings readback",
    input: "mapped test ID, page, filter",
    response:
      "external finding ID, title, severity, active/verified/mitigated, internal case link",
    permission: "viewer",
  },
  "dtrack.sync": {
    title: "Dependency-Track BOM sync",
    input: "approved SBOM digest, mapped project/version",
    response: "upload token, async state, component readback, freshness",
    permission: "reviewer",
  },
  "dtrack.projects": {
    title: "Dependency-Track project readback",
    input: "connection ID, repo ID",
    response:
      "project UUID, version, last BOM import, component count, metrics source",
    permission: "viewer",
  },
  "model.dispatch": {
    title: "Hosted model dispatch",
    input: "allowed provider/model IDs, evidence scope, budget consent",
    response: "model receipt, token usage, outcome or abstention",
    permission: "reviewer + operator allowlist",
  },
  "model.providers": {
    title: "Hosted model providers",
    input: "approved public evidence scope",
    response: "configured providers, execution limits and verified receipts",
    permission: "viewer",
  },
  "model.verify": {
    title: "Verify provider credential",
    input: "provider, approved public report and explicit consent",
    response: "authenticated metadata request receipt",
    permission: "reviewer",
  },
  "auth.sign-up": {
    title: "Create a personal workspace",
    input: "username and password",
    response: "private workspace and browser session",
    permission: "anonymous (rate limited)",
  },
  "hosted.runs": {
    title: "Public tool executions",
    input: "operator session",
    response: "configured tool suite and persisted execution receipts",
    permission: "operator",
  },
  "hosted.start": {
    title: "Launch the pinned public tool workflow",
    input: "approved tool, consent and idempotency key",
    response: "persisted workflow execution",
    permission: "operator",
  },
  "personal.audit": {
    title: "Check npm dependencies",
    input: "repository label, npm lockfile, OSV consent",
    response: "saved report and advisory receipt",
    permission: "personal workspace",
  },
  "auth.login": {
    title: "Session login / logout",
    input: "username or email + password over TLS",
    response: "HttpOnly SameSite cookie, account role/scope; 401 generic",
    permission: "anonymous (rate limited)",
  },
  "auth.invite": {
    title: "Invite acceptance / signup",
    input: "invite token, name, password",
    response:
      "verified | pending_approval | expired | used; role assigned server-side",
    permission: "anonymous with valid invite",
  },
  "auth.recovery": {
    title: "Password recovery",
    input: "email (request) / token + new password (confirm)",
    response: "generic accepted response; confirm returns success or expired",
    permission: "anonymous (rate limited)",
  },
  "auth.sessions": {
    title: "Session list / revoke",
    input: "authenticated identity, session ID",
    response: "sessions: id, created, last_seen, user agent label, current",
    permission: "self",
  },
  "team.members": {
    title: "Team members and invitations",
    input: "page; invite: email + server-approved role/scope",
    response: "members with role/scope; invitation status",
    permission: "operator",
  },
} as const satisfies Record<string, Omit<Operation, "id">>;

export type OpId = keyof typeof OPERATIONS;

export function operation(id: OpId): Operation {
  return { id, ...OPERATIONS[id] };
}

/** Safe same-origin return path for auth screens (no protocol, no //, app-only). */
export function safeReturnTo(raw: string | null | undefined): string {
  if (!raw) return "/";
  if (
    !raw.startsWith("/") ||
    raw.startsWith("//") ||
    raw.includes("\\") ||
    /[%\u0000-\u0020]/.test(raw.split("?")[0])
  )
    return "/";
  if (
    /^\/(login|sign-up|accept-invite|forgot-password|reset-password)\b/.test(
      raw,
    )
  )
    return "/";
  return raw;
}

export interface PasswordRule {
  id: string;
  label: string;
  ok: boolean;
}
export function passwordRules(pw: string, confirm?: string): PasswordRule[] {
  const rules = [
    {
      id: "len",
      label: "14 to 256 characters",
      ok: pw.length >= 14 && pw.length <= 256,
    },
    {
      id: "mix",
      label: "Letters and numbers",
      ok: /[A-Za-z]/.test(pw) && /\d/.test(pw),
    },
    {
      id: "space",
      label: "No leading or trailing spaces",
      ok: pw.length > 0 && pw.trim() === pw,
    },
  ];
  if (confirm !== undefined)
    rules.push({
      id: "match",
      label: "Passwords match",
      ok: pw.length > 0 && pw === confirm,
    });
  return rules;
}
