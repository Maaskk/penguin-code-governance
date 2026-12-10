"""Deterministic coverage companion for exact independently verified R3 evidence."""

import re
from .intelligence_evidence_common import (
    binding,
    digest,
    seal,
    snapshot,
    validated_assessment,
    require,
    bounded,
)

SCHEMA = "appsec.intelligence-coverage.v1"
POLICY = "selected-source-coverage-v1"


def categories(original, result, assessment):
    body = original["record"]
    codes = set()
    reasons = set(result["reason_codes"])
    if body.get("missing_from_snapshot") is True:
        codes.add("missing_record")
    if assessment["identity"] is None:
        codes.add("no_exact_identity")
    if not isinstance(assessment["identity"], dict) or not assessment["identity"].get(
        "version"
    ):
        # This is not an inferred clean component: identity may be unavailable.
        codes.add("identity_unresolved")
    if "package_identity_not_established" in reasons:
        codes.add("no_exact_identity")
    if "withdrawal_as_of_required" in reasons:
        codes.add("cutoff_absent")
    if "withdrawal_after_as_of" in reasons:
        codes.add("future_withdrawal")
    if "withdrawn" in reasons:
        codes.add("withdrawn_source")
    if "invalid_withdrawal_date" in reasons:
        codes.add("malformed_source")
    if reasons & {
        "raw_affected_data_missing",
        "incomplete_affected_projection",
        "unsupported_source_projection",
    }:
        codes.add("source_projection_incomplete")
    if "malformed_or_contradictory_osv" in reasons:
        codes.add("malformed_source")
    if result["format"] == "osv":
        identity = assessment["identity"]
        if identity and identity["ecosystem"] not in ("npm", "PyPI"):
            codes.add("unsupported_ecosystem")
        affected = body.get("affected", [])
        if isinstance(affected, list):
            for row in affected:
                if not isinstance(row, dict):
                    continue
                package = row.get("package")
                if not isinstance(package, dict) or not identity:
                    continue
                # Only inspect exact package observations already presented to R3.
                from packaging.utils import canonicalize_name

                name = package.get("name")
                normalized = (
                    canonicalize_name(name)
                    if isinstance(name, str) and package.get("ecosystem") == "PyPI"
                    else name
                )
                if (
                    package.get("ecosystem") != identity["ecosystem"]
                    or normalized != identity["name"]
                ):
                    continue
                ranges = row.get("ranges", [])
                if isinstance(ranges, list) and any(
                    isinstance(r, dict)
                    and r.get("type")
                    not in (
                        ("ECOSYSTEM", "SEMVER")
                        if identity["ecosystem"] == "npm"
                        else ("ECOSYSTEM",)
                    )
                    for r in ranges
                ):
                    codes.add("unsupported_range")
        aliases = body.get("aliases", [])
        if isinstance(aliases, list) and all(isinstance(v, str) for v in aliases):
            if (
                len({v for v in aliases if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", v)})
                > 1
            ):
                codes.add("ambiguous_aliases")
        elif "aliases" in body:
            codes.add("ambiguous_aliases")
    if result["status"] == "affected_range_match":
        codes.add("affected_evidence")
    elif result["status"] == "evaluated_nonmatch":
        codes.add("not_affected_evidence")
    elif result["status"] == "unknown" and not codes:
        codes.add("unresolved_evidence")
    return sorted(codes)


def build_coverage(inputs, receipt):
    inputs = snapshot(inputs)
    receipt = snapshot(receipt, 4 * 1024**2)
    assessment = validated_assessment(inputs, receipt)
    # R3 has already rejected contradictory same-source IDs and deduplicated exact duplicates.
    originals = {(row["source"], row["id"]): row for row in inputs["records"]}
    entries = []
    all_codes = set()
    component = inputs["component"]
    if not isinstance(component.get("version"), str) or not component.get("version"):
        all_codes.add("missing_version")
    if assessment["identity"] is None:
        all_codes.add("no_exact_identity")
    for row in assessment["advisory_results"]:
        original = originals[(row["source"], row["id"])]
        codes = categories(original, row, assessment)
        all_codes.update(codes)
        entries.append(
            {
                "evidence_id": {
                    "namespace": "source_record",
                    "source_sha256": digest(row["source"]),
                    "record_id_sha256": digest(row["id"]),
                    "record_sha256": row["record_sha256"],
                },
                "format": row["format"],
                "status": row["status"],
                "group_ref_sha256": digest(row["group_id"]),
                "availability": (
                    "record_missing"
                    if original["record"].get("missing_from_snapshot") is True
                    else "record_present"
                ),
                "categories": codes,
                # Bind arbitrary provenance without copying free text/private paths.
                "provenance_sha256": digest(row["provenance"]),
            }
        )
    entries.sort(key=lambda row: digest(row["evidence_id"]))
    groups = sorted(
        [
            {
                "group_ref_sha256": digest(group["id"]),
                "status": group["status"],
                "member_evidence_ids": sorted(
                    [
                        entries_id(assessment["advisory_results"][i])
                        for i in group["members"]
                    ],
                    key=digest,
                ),
                "identity_proof_sha256": digest(group["identity_evidence"]),
            }
            for group in assessment["advisory_groups"]
        ],
        key=lambda row: row["group_ref_sha256"],
    )
    conflicts = sum(group["status"] == "conflict" for group in groups)
    if conflicts:
        all_codes.add("conflicting_source_evidence")
    if not entries:
        all_codes.add("missing_record")
    evidence = dict(
        schema=SCHEMA,
        policy=POLICY,
        assessment_sha256=receipt["sha256"],
        assessment_policy=assessment["policy"],
        binding=binding(inputs, assessment),
        records=entries,
        groups=groups,
        categories=sorted(all_codes),
        availability={
            "selected_record_count": len(entries),
            "present": sum(row["availability"] == "record_present" for row in entries),
            "missing": sum(row["availability"] == "record_missing" for row in entries),
            "state": "not_observed" if not entries else "selected_records_only",
            "source_health": "not_established",
            "comprehensive_coverage": False,
        },
        agreement={
            "conflicting_groups": conflicts,
            "state": (
                "conflict"
                if conflicts
                else "no_observed_conflict" if groups else "not_assessed"
            ),
        },
        review_required=True,
        limitations=[
            "absence_is_not_safety",
            "selected_records_not_global_coverage",
            "source_assertions_not_authenticated",
            "no_applicability_exploitability_or_fix_verdict",
        ],
    )
    return seal(evidence)


def entries_id(row):
    return {
        "namespace": "source_record",
        "source_sha256": digest(row["source"]),
        "record_id_sha256": digest(row["id"]),
        "record_sha256": row["record_sha256"],
    }


def verify_coverage(companion, inputs, receipt):
    try:
        bounded(companion)
        return companion == build_coverage(inputs, receipt)
    except (ValueError, TypeError, KeyError, AttributeError):
        return False
