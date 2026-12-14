"""Result contract for the fixed public GitHub Actions tool suite."""

import re

REPOSITORY = "Maaskk/penguin-code-governance"
WORKFLOW_ID = 451679937
WORKFLOW = ".github/workflows/public-companions.yml"
REF = "penguin-hosted-suite-v1"
SCHEMA = "penguin.public-tool-execution.v1"
TOOLS = {
    "codeql": "Public project Java sources, without a build",
    "gitleaks": "Three approved public project files",
    "spotbugs": "Authored Java bytecode control",
    "trivy": "Public project Dockerfile",
    "syft": "Public frontend package manifest and lockfile",
    "osv": "Public pinned Python dependencies and the offline advisory database",
    "checkov": "Public project Dockerfile",
    "zizmor": "Public GitHub Actions workflow files",
    "opa": "Pinned release policy and public audit summary",
    "cosign": "Authored release artifact and in-toto statement",
    "scorecard": "Eight fixed checks on the public Penguin GitHub repository",
    "zap": "Passively analyze one recorded public sign-in response",
    "code-action": "Preset count of public course review cases in an isolated guest",
}
METRICS = {
    "codeql": {"observations", "diagnostics"},
    "gitleaks": {"files", "redacted_observations"},
    "spotbugs": {"observations"},
    "trivy": {"observations", "diagnostics"},
    "syft": {"components"},
    "osv": {"packages", "observations"},
    "checkov": {"observations", "diagnostics"},
    "zizmor": {"observations", "diagnostics"},
    "opa": {"decision"},
    "cosign": {"verified_signatures", "tampering_rejected"},
    "scorecard": {"score_out_of_10", "checks"},
    "zap": {"observations", "scanner_requests_sent"},
    "code-action": {"cases", "disagreements"},
}


def valid_receipt(doc, *, tool, request, revision, run):
    if (not isinstance(doc, dict) or set(doc) != {
        "schema", "tool", "request", "revision", "run", "status", "metrics", "artifact_sha256"
    } or tool not in TOOLS or doc["schema"] != SCHEMA or doc["tool"] != tool
            or doc["request"] != request or doc["revision"] != revision or doc["run"] != run
            or doc["status"] not in {"complete", "incomplete"}
            or not isinstance(doc["artifact_sha256"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", doc["artifact_sha256"])):
        return False
    metrics = doc["metrics"]
    if not isinstance(metrics, dict) or set(metrics) != METRICS[tool]:
        return False
    for name, value in metrics.items():
        if name == "decision":
            if value not in ("allow", "deny", "review"):
                return False
        elif name == "tampering_rejected":
            if value is not True:
                return False
        elif name == "score_out_of_10":
            if type(value) not in (int, float) or not 0 <= value <= 10:
                return False
        elif type(value) is not int or not 0 <= value <= 100_000:
            return False
    return tool != "zap" or metrics["scanner_requests_sent"] == 0
