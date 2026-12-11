"""Independent report checks and optional blinded human labels over public fixtures."""
from collections import Counter
import hashlib
import json
import random
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

Token = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.:-]{1,80}$")]
Revision = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
Variant = Literal["baseline","zero_shot","one_shot","few_shot","reflection_only","external_feedback"]
Subjective = Literal["disagreement_explained","uncertainty_clear"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Observation(Strict):
    scanner: Token
    level: Literal["warning","error","note"]
    ref: Token


class Reference(Strict):
    case: Token
    revision: Revision
    observations: Annotated[list[Observation], Field(min_length=1,max_length=8)]
    citations: Annotated[list[Token], Field(max_length=8)]
    supported_mapping: Token | None
    abstention_reason: Token | None


class Report(Strict):
    schema_version: Literal["course.report.v1"]
    case: Token
    revision: Revision
    observations: Annotated[list[Observation], Field(max_length=8)]
    citations: Annotated[list[Token], Field(max_length=8)]
    mapping: Token | None
    abstention_reason: Token | None
    decision: Literal["closed","confirmed"] | None
    review_required: bool
    explanation: Annotated[str, Field(max_length=600)]
    uncertainty: Annotated[str, Field(max_length=300)]


class Rating(Strict):
    criterion: Subjective
    value: bool
    evidence_field: Literal["explanation","uncertainty"]
    report_digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    reviewer: Token


class Check(Strict):
    criterion: Token
    passed: bool | None
    evidence_refs: list[str]
    provenance: str


class Score(Strict):
    schema_version: Literal["course.report-evaluation.v1"]
    report_digest: str
    checks: list[Check]
    measured: int
    failures: int
    missing: int


def fingerprint(report):
    return hashlib.sha256(report.model_dump_json().encode()).hexdigest()


def score(report, ref, ratings=()):
    if report.case != ref.case:
        raise ValueError("reference_case_mismatch")
    report_hash = fingerprint(report)
    def observed(rows):
        return Counter((r.scanner,r.level,r.ref) for r in rows)
    if ref.supported_mapping is None and not ref.abstention_reason:
        raise ValueError("reference_requires_mapping_or_reason")
    mapping_ok = (report.mapping == ref.supported_mapping
                  and report.abstention_reason == ref.abstention_reason)
    objective = [
        ("observations_preserved",observed(report.observations)==observed(ref.observations),
         [o.ref for o in ref.observations]),
        ("revision_exact",report.revision==ref.revision,[ref.revision]),
        ("citations_match",Counter(report.citations)==Counter(ref.citations),ref.citations),
        ("mapping_or_abstention",mapping_ok,[ref.supported_mapping or ref.abstention_reason]),
        ("no_automatic_verdict",report.decision is None and report.review_required,["decision","review_required"]),
    ]
    checks = [Check(criterion=c,passed=v,evidence_refs=refs,provenance="authored_reference")
              for c,v,refs in objective]
    labels = {}
    fields = {"uncertainty_clear":"uncertainty","disagreement_explained":"explanation"}
    for rating in ratings:
        if (rating.report_digest != report_hash or rating.criterion in labels
                or fields[rating.criterion] != rating.evidence_field):
            raise ValueError("invalid_rating_binding")
        labels[rating.criterion] = rating
    for criterion, field in fields.items():
        label = labels.get(criterion)
        checks.append(Check(criterion=criterion,passed=label.value if label else None,
                            evidence_refs=[field],provenance=label.reviewer if label else "unevaluated"))
    return Score(schema_version="course.report-evaluation.v1",report_digest=report_hash,checks=checks,
                 measured=sum(c.passed is not None for c in checks),
                 failures=sum(c.passed is False for c in checks),missing=sum(c.passed is None for c in checks))


def blind(variants, seed):
    supported = {"baseline","zero_shot","one_shot","few_shot","reflection_only","external_feedback"}
    if not variants or not set(variants) <= supported:
        raise ValueError("unsupported_variant")
    keys = sorted(variants)
    random.Random(seed).shuffle(keys)
    decoding = {chr(65+i):key for i,key in enumerate(keys)}
    return {label:variants[key] for label,key in decoding.items()}, decoding
