/**
 * Static descriptors of the tools the product is designed to operate
 * (handoff TOOL_MATRIX.csv). This is product metadata — what a tool is for
 * and which operations it supports — never a readiness or result claim.
 * Readiness comes only from the server ("tools.status" contract).
 */
import type { OpId } from "./contracts";

export type ToolCategory =
  | "Scanners"
  | "Supply chain"
  | "Infrastructure"
  | "Vulnerability management"
  | "Policy & provenance"
  | "Runtime & AI"
  | "CI/CD";

export interface ToolOp {
  id: string;
  label: string;
  effect: string;
  external?: boolean;
  contract: OpId;
}

export interface Tool {
  id: string;
  name: string;
  category: ToolCategory;
  summary: string;
  /** Known state at inspected revision 9e9ad7e (source-inspected, not live). */
  known: string;
  scope: string;
  link: string;
  ops: ToolOp[];
  blocked?: string;
  restricted?: boolean;
}

const scan = (what: string): ToolOp => ({
  id: "scan",
  label: "Run fresh scan",
  effect: `Queues a ${what} scan of the approved revision through the worker registry.`,
  contract: "tools.operation",
});
const preflight: ToolOp = {
  id: "preflight",
  label: "Check availability",
  effect:
    "Asks the server for version, configuration and eligibility. No side effects.",
  contract: "tools.status",
};

export const TOOLS: Tool[] = [
  {
    id: "semgrep",
    name: "Semgrep",
    category: "Scanners",
    summary: "Multi-language SAST with pinned rulesets.",
    known: "Worker path exists; fresh UI profile missing",
    scope: "Approved revision, language-eligible files",
    link: "https://semgrep.dev/",
    ops: [preflight, scan("Semgrep")],
  },
  {
    id: "bandit",
    name: "Bandit",
    category: "Scanners",
    summary: "Python security linter.",
    known: "Worker path exists; fresh UI profile missing",
    scope: "Python sources of approved revision",
    link: "https://github.com/PyCQA/bandit",
    ops: [preflight, scan("Bandit")],
  },
  {
    id: "pmd",
    name: "PMD",
    category: "Scanners",
    summary: "Java static analysis with security rules.",
    known: "Worker path exists; fresh UI profile missing",
    scope: "Java sources of approved revision",
    link: "https://pmd.github.io/",
    ops: [preflight, scan("PMD")],
  },
  {
    id: "codeql",
    name: "CodeQL",
    category: "Scanners",
    summary: "Semantic code analysis; licensed approved scope only.",
    known: "Historical run incomplete; runtime eligibility to verify",
    scope: "Licensed approved repositories only",
    link: "https://codeql.github.com/",
    ops: [preflight, scan("CodeQL")],
  },
  {
    id: "gitleaks",
    name: "Gitleaks",
    category: "Scanners",
    summary: "Secret detection. Restricted workflow; metadata only.",
    known: "Restricted workflow; never exposed in general findings",
    scope: "Separately authorized restricted audit",
    link: "https://github.com/gitleaks/gitleaks",
    ops: [
      preflight,
      { ...scan("restricted secrets"), label: "Run restricted audit" },
    ],
    restricted: true,
  },
  {
    id: "spotbugs",
    name: "SpotBugs / FindSecBugs",
    category: "Scanners",
    summary: "Bytecode analysis of a trusted precompiled artifact.",
    known: "Operator fixture only",
    scope: "Trusted precompiled Java artifact digest",
    link: "https://spotbugs.github.io/",
    ops: [
      preflight,
      {
        id: "scan",
        label: "Scan approved artifact",
        effect:
          "Analyses the approved artifact digest. Never runs build scripts.",
        contract: "tools.operation",
      },
    ],
  },
  {
    id: "trivy",
    name: "Trivy",
    category: "Supply chain",
    summary: "Dependency, IaC and container scanning by approved mode.",
    known: "Worker path; mode eligibility to verify",
    scope: "Approved mode per artifact",
    link: "https://github.com/aquasecurity/trivy",
    ops: [preflight, scan("Trivy")],
  },
  {
    id: "syft",
    name: "Syft",
    category: "Supply chain",
    summary: "CycloneDX SBOM generation for an authorized revision.",
    known: "enrolled_full optional companion",
    scope: "Authorized revision",
    link: "https://github.com/anchore/syft",
    ops: [
      preflight,
      {
        id: "sbom",
        label: "Generate SBOM",
        effect: "Produces a CycloneDX inventory and digest for the revision.",
        contract: "tools.operation",
      },
    ],
  },
  {
    id: "osv",
    name: "OSV-Scanner",
    category: "Supply chain",
    summary: "Advisory matching against approved offline data.",
    known: "enrolled_full optional companion",
    scope: "Lockfiles of approved revision",
    link: "https://github.com/google/osv-scanner",
    ops: [preflight, scan("advisory")],
  },
  {
    id: "dependency-track",
    name: "Dependency-Track",
    category: "Supply chain",
    summary: "BOM management: project/version mapping, upload, readback.",
    known: "Isolated BOM acceptance; live controls missing",
    scope: "Mapped project/version, approved SBOM digest",
    link: "https://dependencytrack.org/",
    ops: [
      preflight,
      {
        id: "sync",
        label: "Sync SBOM",
        effect:
          "Uploads the approved SBOM to the mapped project version and polls readback.",
        external: true,
        contract: "dtrack.sync",
      },
    ],
  },
  {
    id: "checkov",
    name: "Checkov",
    category: "Infrastructure",
    summary: "IaC policy checks.",
    known: "enrolled_full optional companion",
    scope: "IaC files of approved revision",
    link: "https://www.checkov.io/",
    ops: [preflight, scan("IaC")],
  },
  {
    id: "zizmor",
    name: "Zizmor",
    category: "CI/CD",
    summary:
      "GitHub Actions workflow security checks. Never executes workflows.",
    known: "enrolled_full optional companion",
    scope: ".github/workflows of approved revision",
    link: "https://github.com/zizmorcore/zizmor",
    ops: [preflight, scan("workflow")],
  },
  {
    id: "github-ci",
    name: "GitHub CI/CD",
    category: "CI/CD",
    summary: "PR currentness and metadata-only status, private admission.",
    known: "Live C01/C02 pending",
    scope: "Authorized PRs",
    link: "https://docs.github.com/en/actions",
    ops: [preflight],
  },
  {
    id: "defectdojo",
    name: "DefectDojo",
    category: "Vulnerability management",
    summary:
      "Products, engagements, tests, import/reimport and finding lifecycle.",
    known: "Scoped imports accepted; live application controls missing",
    scope: "Mapped product / engagement / test",
    link: "https://docs.defectdojo.com/automation/api/api-v2-docs/",
    ops: [
      preflight,
      {
        id: "publish",
        label: "Import / reimport",
        effect:
          "Publishes a sealed audit to the mapped test with close_old_findings=false and reads back the result.",
        external: true,
        contract: "dojo.publish",
      },
    ],
  },
  {
    id: "opa",
    name: "OPA / Conftest",
    category: "Policy & provenance",
    summary: "Evaluate versioned verified evidence: allow / review / deny.",
    known: "enrolled_full optional companion",
    scope: "Sealed evidence bundle",
    link: "https://www.conftest.dev/",
    ops: [
      preflight,
      {
        id: "evaluate",
        label: "Evaluate policy",
        effect: "Evaluates the pinned policy against verified evidence.",
        contract: "tools.operation",
      },
    ],
  },
  {
    id: "cosign",
    name: "Cosign / in-toto",
    category: "Policy & provenance",
    summary: "Verify signature and provenance of an approved digest.",
    known: "Operator fixture only",
    scope: "Approved artifact digest",
    link: "https://github.com/sigstore/cosign",
    ops: [
      preflight,
      {
        id: "verify",
        label: "Verify artifact",
        effect:
          "Verifies signature and provenance. Keys never reach the browser.",
        contract: "tools.operation",
      },
    ],
  },
  {
    id: "scorecard",
    name: "OpenSSF Scorecard",
    category: "Policy & provenance",
    summary: "Repository hygiene report with provenance.",
    known: "Offline report implemented",
    scope: "Authorized project snapshot",
    link: "https://github.com/ossf/scorecard",
    ops: [preflight, scan("Scorecard")],
  },
  {
    id: "zap",
    name: "OWASP ZAP",
    category: "Runtime & AI",
    summary: "Passive baseline against an authorized disposable target.",
    known: "Operator fixture only",
    scope: "Approved disposable target — no arbitrary URL, no active scan",
    link: "https://www.zaproxy.org/",
    ops: [
      preflight,
      {
        id: "baseline",
        label: "Run passive baseline",
        effect: "Passive scan of the approved target only.",
        contract: "tools.operation",
      },
    ],
  },
  {
    id: "otel",
    name: "OpenTelemetry",
    category: "Runtime & AI",
    summary: "Recorded stage and tool spans for jobs.",
    known: "Scoped local spans accepted",
    scope: "Job traces",
    link: "https://opentelemetry.io/",
    ops: [preflight],
  },
  {
    id: "mcp",
    name: "MCP",
    category: "Runtime & AI",
    summary: "Scoped tool calls with receipts via worker stdio.",
    known: "Public pinned profile verified",
    scope: "Permitted inputs of the job",
    link: "https://modelcontextprotocol.io/",
    ops: [preflight],
  },
  {
    id: "code-action",
    name: "Code as Action",
    category: "Runtime & AI",
    summary: "Bounded aggregate template in a pinned isolated guest.",
    known: "Guest absent on VPS",
    scope: "Approved templates only",
    link: "https://modelcontextprotocol.io/",
    ops: [preflight],
    blocked: "Analytics guest image is not installed on the server.",
  },
  {
    id: "hosted-models",
    name: "Groq / Gemini",
    category: "Runtime & AI",
    summary: "Hosted inference with consent, allowlist and budget.",
    known: "Historical hosted acceptance; launcher offline",
    scope: "Allowlisted evidence, no secrets",
    link: "https://console.groq.com/",
    ops: [
      preflight,
      {
        id: "dispatch",
        label: "Dispatch with consent",
        effect:
          "Sends allowlisted evidence to the configured model within budget.",
        external: true,
        contract: "model.dispatch",
      },
    ],
  },
  {
    id: "optional-models",
    name: "OpenRouter / Alibaba / Ollama",
    category: "Runtime & AI",
    summary: "Optional providers when verified and configured.",
    known: "Do not assume available",
    scope: "Operator-verified only",
    link: "https://ollama.com/",
    ops: [preflight],
  },
  {
    id: "scopeforge",
    name: "ScopeForge",
    category: "Policy & provenance",
    summary: "Assessment tool — interface not yet specified.",
    known: "Not implemented; interface unspecified",
    scope: "—",
    link: "",
    ops: [],
    blocked: "Contract and licensing not identified. Owner decision required.",
  },
];

export const CATEGORIES: ToolCategory[] = [
  "Scanners",
  "Supply chain",
  "Infrastructure",
  "Vulnerability management",
  "Policy & provenance",
  "Runtime & AI",
  "CI/CD",
];

export function toolById(id: string | undefined): Tool | undefined {
  return TOOLS.find((t) => t.id === id);
}

export function filterTools(q: string, category: string): Tool[] {
  const term = q.trim().toLowerCase();
  return TOOLS.filter(
    (t) =>
      (!category || t.category === category) &&
      (!term ||
        (t.name + " " + t.summary + " " + t.category)
          .toLowerCase()
          .includes(term)),
  );
}
