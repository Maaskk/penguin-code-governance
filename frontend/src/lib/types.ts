/**
 * DTOs mirrored from the RC FastAPI routes (deploy/*.py at 4dfe9e3).
 * Fields the backend may omit are optional. Never widen a type to make the
 * UI easier; render "not recorded" instead.
 */

export type Level = "error" | "warning" | "note";
export type Lifecycle =
  | "open"
  | "investigating"
  | "awaiting_evidence"
  | "reviewed";
export type DecisionStatus = "confirmed" | "dismissed" | "deferred";

/** GET /api/runs (deploy/server.py) */
export interface RunSummary {
  id: string;
  title: string;
  repo: string;
  commit: string;
  findings: number;
}

export interface ScannerReceipt {
  sha256: string | null;
  issues: string[];
  results_read: number;
}
export type Coverage = Record<
  string,
  { base?: ScannerReceipt; head: ScannerReceipt }
>;

/** One original scanner record inside a report review group. */
export interface Observation {
  tool: string;
  rule: string;
  file: string;
  line: number;
  message: string;
  severity: string;
  raw_severity?: string | null;
  severity_source?: string;
  result_kind?: string;
  state: string;
  source_ref?: string;
  location_index?: number | null;
  fingerprint?: Record<string, unknown>;
  vulnerability_metadata?: { kind: string; value: string; origin: string }[];
}

export interface HistoryEntry {
  kind: string;
  version: number;
  value: {
    reviewer?: string;
    recorded_at?: string;
    status?: string;
    priority?: string;
    reason?: string;
    text?: string;
    owner?: string | null;
    request_version?: number;
    title?: string;
    description?: string;
    proposed_severity?: string;
    [k: string]: unknown;
  };
}

export interface Decision {
  status: DecisionStatus;
  priority: Level;
  reason: string;
  reviewer?: string;
  recorded_at?: string;
  version?: number;
}

export interface AsvsAssessment {
  id: string;
  level: number;
  source: string;
  source_sha256: string;
  status: string;
  question: string;
  evidence_refs?: string[];
}

/** One investigation from GET /api/workspace/{key} (deploy/workspace.py cases()). */
export interface Investigation {
  id: string;
  origin: "scanner" | "manual";
  title: string;
  file?: string;
  line?: number;
  family?: string;
  evidence: Observation[];
  priority?: string;
  proposed_severity?: Level;
  description?: string;
  needs_review?: boolean;
  correlation?: string;
  asvs_topic?: string | null;
  asvs_assessment?: AsvsAssessment;
  taxonomy?: {
    cwe_ids: string[];
    cve_ids: string[];
    advisory_ids: string[];
    status: string;
  };
  version: number;
  status: Lifecycle;
  owner: string | null;
  history: HistoryEntry[];
  decision?: Decision;
  advice?: { question: string; model: string; trace: unknown[] };
  evidence_requests?: {
    version: number;
    text: string;
    resolved: boolean;
    response?: string;
  }[];
}

export interface PersonalAuditReceipt {
  repository: string;
  ecosystem: "npm";
  packages_checked: number;
  entries_skipped: number;
  matches: number;
  checked_at: string;
  lockfile_sha256: string;
  osv_response_sha256: string;
}

export interface Workspace {
  repo: string;
  commit: string;
  tools: Record<string, "complete" | "incomplete" | string>;
  pipeline: { id: number; conclusion: string } | null;
  coverage?: Coverage | null;
  personal_audit?: PersonalAuditReceipt;
  can_review: boolean;
  user: string;
  investigations: Investigation[];
}

/** GET /api/workspace/inbox/all (deploy/integration.py) */
export interface InboxRow {
  id: string;
  title: string;
  status: Lifecycle;
  owner: string | null;
  version: number;
  priority?: string | null;
  proposed_severity?: string | null;
  run: string;
  repo: string;
  commit: string;
}
export interface InboxPage {
  items: InboxRow[];
  total: number;
  offset: number;
  snapshot: { through_event: number; through_report: number };
}

/** GET /api/workspace/activity/all */
export interface ActivityEvent {
  seq: number;
  run: string;
  case_id: string;
  kind: string;
  repo: string;
  value: HistoryEntry["value"];
}

/** GET /api/workspace/{key}/{fid}/source/{index} (app/source_evidence.py) */
export interface Citation {
  id: string;
  commit: string;
  path: string;
  blob: string;
  sha256: string;
  start: number;
  end: number;
  text: string;
}

/** deploy/audit_jobs.py */
export type JobStatus =
  | "queued"
  | "running"
  | "review_ready"
  | "cancelled"
  | "interrupted"
  | "timed_out"
  | "failed"
  | string;
export interface AuditJob {
  id: string;
  run: string;
  profile: string;
  inference: "offline" | "hosted";
  status: JobStatus;
  cursor: number;
  deadline: number;
  issue: string | null;
  report_id: string | null;
  version: number;
  source_sha: string;
  completed?: string[];
  total_stages?: number;
}
export interface CourseReceipt {
  status: string;
  tool: string;
  receipt_digest: string;
  output_digest: string;
  cases: number;
  disagreements: number;
  source_unknown: number;
  asvs_unknown: number;
  analytics: string;
  model_requests: number;
  duration_ms: number;
  reflection?: {
    totals?: Record<
      string,
      { failures: number; measured: number; unjudged: number }
    >;
  };
}

export interface StageBase {
  course?: CourseReceipt;
  telemetry?: { name: string; trace_id: string; span_id: string };
  agent?: string;
  started_at?: number;
  duration_ms?: number;
  [k: string]: unknown;
}
export type JobTrace = Partial<
  Record<"collect" | "correlate" | "investigate" | "report", StageBase>
>;
export interface IntegrationRow {
  tool: string;
  kind: "scanner" | "restricted_scanner" | "companion" | "external";
  status: string;
  observations?: number;
  components?: number;
  decision?: "allow" | "deny" | "review";
}
export interface JobIntegrations {
  job: string;
  status: string;
  revision: string;
  scanners: IntegrationRow[];
  companions: IntegrationRow[];
  external: IntegrationRow[];
  review_required: boolean;
  production_approved: boolean;
}

/** deploy/integration.py receipts */
export interface PipelineAttempt {
  receipt: {
    id: number;
    attempt: number;
    commit: string;
    repo: string;
    status: "queued" | "in_progress" | "completed";
    conclusion: string | null;
    schema_version: number;
  };
  version: number;
  publisher: string;
  recorded_at: string;
}
export interface ExecutionReceipt {
  id: string;
  version: number;
  digest: string;
  publisher: string;
  recorded_at: string;
  result: Record<string, unknown> & { mode?: string };
  associations: {
    case_id: string;
    relationship: string;
    claim_subject: boolean;
  }[];
}
export interface SignedReceipt {
  digest: string;
  publisher: string;
  recorded_at: string;
  receipt: Record<string, unknown>;
}

/** deploy/catalog_api.py */
export interface CatalogSource {
  name: string;
  kind: string;
  url: string;
  version: string;
  sha256: string;
  count: number;
  retrieved_at?: string;
}
export interface CatalogPage {
  snapshot: string;
  kind: string;
  total: number;
  limit: number;
  offset: number;
  items: Record<string, unknown>[];
  status: string;
  applicability: string;
  identity?: string;
}
export interface FindingIntelligence {
  repo: string;
  commit: string;
  finding: string;
  scanner_metadata: {
    cwe_ids: string[];
    cve_ids: string[];
    advisory_ids: string[];
    status: string;
  } | null;
  catalog_matches: {
    kind: string;
    id: string;
    status: string;
    relationship?: string;
    total?: number;
    items: Record<string, unknown>[];
  }[];
  applicability: string;
  status: string;
  snapshot?: string;
}
export interface ToolInventory {
  schema: string;
  tools: { role: string; id: string; status: string; implementation: string }[];
  dispatch: string;
  model_required: boolean;
}
export interface DependencyPage {
  repo: string;
  commit: string;
  status: "published" | "not_published";
  kind: string;
  total: number;
  items: Record<string, unknown>[];
  artifacts?: Record<
    string,
    { sha256: string | null; status: string; count: number }
  >;
  sbom_spec_version?: string;
  applicability: string;
  limit?: number;
  offset?: number;
}

/** deploy/pr_api.py */
export interface PullRequestReview extends Record<string, unknown> {
  id?: string;
  repo?: string;
  number?: number;
  recorded_at: string;
}
export interface Paged<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  [k: string]: unknown;
}
