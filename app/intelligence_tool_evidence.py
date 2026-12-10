"""Read-only deterministic evidence interface for future platform-owned A3/A4 tools."""

from .intelligence_coverage import build_coverage, verify_coverage
from .intelligence_evidence_common import bounded, digest, require, seal, snapshot

SCHEMA = "appsec.intelligence-tool-evidence.v1"
POLICY = "agent-evidence-guidance-v1"
ROLES = ("A3", "A4")


def build_tool_evidence(inputs, assessment_receipt, coverage_receipt, *, role):
    inputs = snapshot(inputs)
    assessment_receipt = snapshot(assessment_receipt, 4 * 1024**2)
    coverage_receipt = snapshot(coverage_receipt, 1024**2)
    require(role in ROLES, "unsupported_agent_role")
    require(
        verify_coverage(coverage_receipt, inputs, assessment_receipt),
        "coverage_evidence_mismatch",
    )
    coverage = coverage_receipt["evidence"]
    categories = set(coverage["categories"])
    records = coverage["records"]
    conflicts = coverage["agreement"]["conflicting_groups"]
    affected = sum(row["status"] == "affected_range_match" for row in records)
    nonmatch = sum(row["status"] == "evaluated_nonmatch" for row in records)
    unknown = sum(row["status"] == "unknown" for row in records)
    inactive = sum(row["status"] == "inactive_record" for row in records)
    missing = coverage["availability"]["missing"]
    if conflicts:
        status = "conflict"
        guidance = ["inspect_conflicting_source_evidence", "request_human_review"]
    elif not records or categories & {"missing_version", "no_exact_identity"}:
        status = "not_assessed"
        guidance = [
            "establish_exact_identity_and_select_evidence",
            "request_human_review",
        ]
    elif (
        unknown
        or inactive
        or missing
        or coverage["binding"]["as_of"] is None
        or categories
        & {
            "ambiguous_aliases",
            "unsupported_range",
            "unsupported_ecosystem",
            "source_projection_incomplete",
            "malformed_source",
        }
    ):
        status = "insufficient_evidence"
        guidance = [
            "resolve_missing_temporal_or_source_evidence",
            "request_human_review",
        ]
        if affected:
            guidance.append("retain_independent_positive_evidence")
    else:
        status = "candidate_review"
        guidance = [
            (
                "review_selected_affected_range_evidence"
                if affected
                else "review_selected_nonmatch_evidence"
            ),
            "do_not_infer_exploitability_or_global_safety",
            "request_human_review",
        ]
    bound = coverage["binding"]
    references = [
        {"namespace": "r3_assessment", "sha256": assessment_receipt["sha256"]},
        {"namespace": "r4_coverage", "sha256": coverage_receipt["sha256"]},
    ] + [row["evidence_id"] for row in records]
    references.sort(key=digest)
    inputs_digest = digest(
        dict(
            role=role,
            assessment_sha256=assessment_receipt["sha256"],
            coverage_sha256=coverage_receipt["sha256"],
            binding=bound,
        )
    )
    result = dict(
        schema=SCHEMA,
        policy=POLICY,
        tool="intelligence_evidence",
        tool_version="1",
        role=role,
        status=status,
        binding=bound,
        evidence_id={
            "namespace": "intelligence_tool_result",
            "role": role,
            "input_sha256": inputs_digest,
        },
        input_sha256=inputs_digest,
        assessment_policy=coverage["assessment_policy"],
        coverage_policy=coverage["policy"],
        evidence_references=references,
        summary=dict(
            selected_records=len(records),
            affected_evidence=affected,
            nonmatch_evidence=nonmatch,
            unknown_evidence=unknown,
            inactive_records=inactive,
            missing_records=missing,
            conflicting_groups=conflicts,
            comprehensive_coverage=False,
            source_authentication="not_established",
        ),
        next_review=sorted(guidance),
        human_review_required=True,
        automatic_decisions=0,
        model_requests=0,
        network_requests=0,
        limitations=[
            "pure_interface_not_agent_execution",
            "no_priority_or_remediation_decision",
            "selected_evidence_not_global_security_state",
            "no_raw_records_or_free_text",
        ],
    )
    return seal(result)


def verify_tool_evidence(
    tool_receipt, inputs, assessment_receipt, coverage_receipt, *, role
):
    try:
        bounded(tool_receipt)
        return tool_receipt == build_tool_evidence(
            inputs, assessment_receipt, coverage_receipt, role=role
        )
    except (ValueError, TypeError, KeyError, AttributeError):
        return False
