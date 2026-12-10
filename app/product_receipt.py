"""Metadata-only product receipt contract shared by worker and report server."""
import hashlib
import json
import re

if __package__:
    from .agents import audit
    from .dependency_correlation import pairs
    from .product_governance import GUIDANCE
else:
    from agents import audit
    from dependency_correlation import pairs
    from product_governance import GUIDANCE

SCHEMA="appsec.product-review-receipt.v1"
R3_SCHEMA="appsec.product-review-receipt.v2"
R3_POLICY="dependency-assessment-identity-time-v3"
R3_STATUSES={"no_exact_candidate","restricted","unsupported_advisory_identity","deferred_selector_budget","verified_assessment"}
R3_AGGREGATES={"affected_range_match","conflict","unknown","evaluated_nonmatch","inactive_record"}
R3_REASONS={"invalid_withdrawal_date","withdrawal_as_of_required","withdrawal_after_as_of","withdrawn",
    "incomplete_affected_projection","raw_affected_data_missing","malformed_or_contradictory_osv",
    "package_identity_not_established","supported_osv_evidence","unsupported_or_incomplete_osv",
    "malformed_nvd","rejected","configuration_and_bound_target_match","complete_relevant_configuration_nonmatch",
    "target_or_environment_unresolved","unsupported_or_invalid_nvd","component_identity_unknown",
    "unsupported_source_projection","reviewed_mapping_missing","complete_configuration_missing",
    "component_mapping_context_missing","missing_exact_records","other_bounded_reason"}

STAGES=["A1_intake","A2_correlate","A3_investigate","A4_review"]
STATUSES={"syntactic_observation","insufficient_evidence","not_routed","restricted","budget_deferred"}
OBSERVATIONS={"assert_statement","weak_digest_named_call","weak_digest_literal_only",
    "shell_true","yaml_loader_named","pickle_load_named","eval_named_call","tls_verify_false",
    "sql_plus_expression","temporary_name_call","print_named_call","legacy_cipher_named_call",
    "sql_named_call_other_argument","sql_local_may_dependency",
    "urlopen_named_call","urlopen_literal_http_scheme","urlopen_literal_other_scheme","password_like_literal",
    "docker_stage_user_missing","docker_stage_root_user","docker_stage_numeric_nonroot_user",
    "docker_stage_named_or_dynamic_user","docker_stage_healthcheck_missing",
    "docker_stage_healthcheck_disabled","docker_stage_healthcheck_declared"}
HASH=re.compile(r"[0-9a-f]{64}")
MAX_BYTES=262144


def require(ok):
    if not ok:
        raise ValueError("Invalid product review receipt")


def encode(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def digest(obj):
    return hashlib.sha256(encode(obj)).hexdigest()


def binding(report):
    require("coverage" in report)
    return digest({k:report[k] for k in ("repo","commit","tools","findings","coverage")}
                  | {"dependency_inventory":report.get("dependency_inventory")})


def refs(evidence):
    return sorted([{"tool":e["tool"],"source_ref":e["source_ref"],"location_index":e.get("location_index")}
                   for e in evidence],key=encode)


def case_bindings(report):
    """Rebuild case identity and pairing from admitted report, not receipt assertions."""
    audited=audit({k:report[k] for k in ("repo","commit","tools","findings")})
    inv=report.get("dependency_inventory")
    linked=pairs(audited["reviews"],inv) if inv and report["tools"].get("trivy")=="complete" else {}
    removed={r["id"] for r in linked.values()}
    cases={}
    for r in audited["reviews"]:
        if r["id"] not in removed:
            cases[r["id"]]={"refs":refs(r["evidence"]),"paths":{e["file"] for e in r["evidence"]},
                             "restricted":any(e["tool"]=="gitleaks" for e in r["evidence"]),
                             "priority":r["priority"],"requirement":(r.get("asvs_assessment") or {}).get("id"),
                             "kind":"scanner_finding","legacy_case":r["id"]}
    if inv:
        for v in inv["vulnerabilities"]:
            key=digest([report["repo"],report["commit"],v["source_ref"]])[:24]
            r=linked.get(v["source_ref"])
            cases[key]={"refs":refs([{"tool":"trivy-native","source_ref":v["source_ref"]}]+(r["evidence"] if r else [])),
                         "paths":{v["target"]}|({e["file"] for e in r["evidence"]} if r else set()),
                         "restricted":False,"priority":v["scanner_severity"],"requirement":None,
                         "kind":"dependency_observation","legacy_case":r["id"] if r else None}
    return cases


def build(result,*,intelligence=False):
    require(result["status"]=="review_ready" and result["completed"]==STAGES
            and result["review_required"] is True and result["production_approved"] is False)
    a2=result["outputs"]["A2_correlate"]
    a3=result["outputs"]["A3_investigate"]
    a4=result["outputs"]["A4_review"]
    selected={c["id"]:c for c in a2["selected_cases"]}
    investigations={c["case"]:c for c in a3["investigations"]}
    require(a4["automatic_decisions"]==0)
    rows=[]
    for q in a4["queue"]:
        i=investigations[q["case"]]
        s=i["semantic"]
        require(q["decision"] is None)
        rows.append({"id":q["case"],"refs":refs(selected[q["case"]]["evidence"]),
                     "semantic_status":s["status"],"observations":s["observations"],
                     "citation_ids":sorted({c["id"] for c in s["citations"]}),
                     "catalog_receipts":sorted(set(i["lookup_receipts"])),
                     "attention":q["attention"],"guidance":q["guidance"]["code"]})
    contract=result["contract"]
    if intelligence:
        require("dependency_intelligence" in contract)
        evidence=a3["dependency_intelligence"]
        require(set(evidence)=={c["id"] for c in selected.values() if c["kind"]=="dependency_observation"}
                and {q["case"]:q["dependency_intelligence"] for q in a4["queue"] if "dependency_intelligence" in q}==evidence)
        for row in rows:
            if row["id"] in evidence:
                row["dependency_intelligence"]=evidence[row["id"]]
    body={"schema":R3_SCHEMA if intelligence else SCHEMA,"repo":contract["repository"],"commit":contract["commit"],
          "report_binding":contract["report_binding"],"bundle_sha256":contract["bundle_sha256"],
          "catalog_sha256":contract["catalog_sha256"],"snapshot":contract["snapshot"],
          "runtime_sha256":contract["runtime_sha256"],"total_cases":a2["total_cases"],
          "deferred_cases":a2["deferred_cases"],"cases":rows,"review_required":True}
    return {"sha256":digest(body),"receipt":body}


def validate_selection(value,count):
    fields={"mode","index_status","exact_records","alias_candidates","accepted_alias_records",
            "rejected_alias_records","source_status_counts"}
    require(isinstance(value,dict) and fields<=set(value)<=fields|{"withdrawal_recovery"}
            and value["mode"]=="source_declared_osv_aliases_v1"
            and value["index_status"] in ("available","index_unavailable","not_cve"))
    for key in ("exact_records","alias_candidates","accepted_alias_records"):
        require(type(value[key]) is int and 0<=value[key]<=100)
    rejected=value["rejected_alias_records"]
    require(isinstance(rejected,dict) and set(rejected)<={"dangling_index","index_not_confirmed_by_record",
            "ambiguous_cve_identity","unsupported_osv_projection"}
            and all(type(n) is int and 0<n<=100 for n in rejected.values()))
    require(value["accepted_alias_records"]+sum(rejected.values())==value["alias_candidates"]
            and value["exact_records"]+value["accepted_alias_records"]==count
            and (value["index_status"]=="available" or value["alias_candidates"]==0))
    if "withdrawal_recovery" in value:
        recovery=value["withdrawal_recovery"]
        require(isinstance(recovery,dict) and recovery.get("policy")=="verified_absent_withdrawal_v1")
        common={"policy","verified_absent","explicit_withdrawal_preserved"}
        if set(recovery)==common|{"archive_sha256"}:
            hashes=[recovery["archive_sha256"]]; missing=0
        else:
            require(set(recovery)==common|{"archive_sha256s","archive_unavailable"})
            hashes=recovery["archive_sha256s"]; missing=recovery["archive_unavailable"]
        require(isinstance(hashes,list) and len(hashes)<=32 and all(isinstance(x,str) and HASH.fullmatch(x) for x in hashes)
                and len(set(hashes))==len(hashes)
                and all(type(n) is int and 0<=n<=count for n in (recovery["verified_absent"],recovery["explicit_withdrawal_preserved"],missing))
                and recovery["verified_absent"]+recovery["explicit_withdrawal_preserved"]+missing<=count
                and (bool(hashes)==bool(recovery["verified_absent"]+recovery["explicit_withdrawal_preserved"])))
    states=value["source_status_counts"]
    require(isinstance(states,dict) and set(states)<={"affected_range_match","evaluated_nonmatch","unknown","inactive_record"}
            and all(type(n) is int and 0<n<=100 for n in states.values())
            and (0<sum(states.values())<=count if count else not states))


def validate_intelligence(row,report,case):
    from datetime import datetime
    base={"status","applicability","review_required"}
    require(isinstance(row,dict) and base<=set(row) and row["status"] in R3_STATUSES
            and row["applicability"]=="not_assessed" and row["review_required"] is True)
    if row["status"]!="verified_assessment":
        require(set(row)==base)
        return
    fields=base|{"aggregate","assessment_sha256","input_sha256","catalog_records","policy","as_of","reason_counts"}
    require(fields<=set(row)<=fields|{"selection"}
            and row["aggregate"] in R3_AGGREGATES and row["policy"]==R3_POLICY
            and type(row["catalog_records"]) is int and 0<=row["catalog_records"]<=100)
    for key in ("assessment_sha256","input_sha256"):
        require(isinstance(row[key],str) and HASH.fullmatch(row[key]))
    cutoff=row["as_of"]
    if cutoff is not None:
        require(isinstance(cutoff,str) and len(cutoff)<=32 and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",cutoff)
            and not cutoff.endswith("-00:00"))
        datetime.fromisoformat(cutoff.replace("Z","+00:00"))
    reasons=row["reason_counts"]
    require(isinstance(reasons,dict) and 0<len(reasons)<=len(R3_REASONS) and set(reasons)<=R3_REASONS
            and all(type(v) is int and 0<v<=100 for v in reasons.values()))
    count=row["catalog_records"]
    require((count==0 and reasons=={"missing_exact_records":1} and row["aggregate"]=="unknown")
            or (count>0 and "missing_exact_records" not in reasons and 0<sum(reasons.values())<=2*count))
    if "selection" in row:
        validate_selection(row["selection"],count)
    # Independently require a unique native observation with an exact linked
    # component and matching installed version. This does not attest the digest.
    inv=report["dependency_inventory"]
    native=[r["source_ref"] for r in case["refs"] if r["tool"]=="trivy-native"]
    require(len(native)==1)
    links=[r["component_ref"] for r in inv["candidate_links"] if r["vulnerability_ref"]==native[0]]
    vulnerabilities=[r for r in inv["vulnerabilities"] if r["source_ref"]==native[0]]
    components=[r for r in inv["components"] if r["source_ref"] in links]
    require(len(links)==len(vulnerabilities)==len(components)==1 and bool(components[0]["version"])
            and components[0]["version"]==vulnerabilities[0]["package"]["installed_version"])


def validate(envelope,report):
    require(isinstance(envelope,dict) and set(envelope)=={"sha256","receipt"})
    require(len(encode(envelope))<=MAX_BYTES)
    body=envelope["receipt"]
    require(isinstance(body,dict) and set(body)=={"schema","repo","commit","report_binding","bundle_sha256",
        "catalog_sha256","snapshot","runtime_sha256","total_cases","deferred_cases","cases","review_required"})
    require(envelope["sha256"]==digest(body) and body["schema"] in (SCHEMA,R3_SCHEMA) and body["review_required"] is True)
    require(body["repo"]==report["repo"] and body["commit"]==report["commit"] and body["report_binding"]==binding(report))
    for k in ("report_binding","bundle_sha256","catalog_sha256","snapshot","runtime_sha256"):
        require(isinstance(body[k],str) and HASH.fullmatch(body[k]))
    cases=case_bindings(report)
    rows=body["cases"]
    require(isinstance(rows,list) and len(rows)<=32 and type(body["total_cases"]) is int and
            type(body["deferred_cases"]) is int and body["total_cases"]==len(cases) and
            body["deferred_cases"]==len(cases)-len(rows))
    seen=set()
    for r in rows:
        fields={"id","refs","semantic_status","observations","citation_ids","catalog_receipts","attention","guidance"}
        require(isinstance(r,dict) and fields<=set(r)<=fields|{"dependency_intelligence"})
        ident=r["id"]
        require(isinstance(ident,str) and ident in cases and ident not in seen)
        seen.add(ident)
        c=cases[ident]
        has_intel=body["schema"]==R3_SCHEMA and c["kind"]=="dependency_observation"
        require(("dependency_intelligence" in r)==has_intel)
        if has_intel:
            validate_intelligence(r["dependency_intelligence"],report,c)
        require(encode(r["refs"])==encode(c["refs"]))
        require(r["semantic_status"] in STATUSES and r["guidance"] in GUIDANCE and
                r["attention"] in ("known_exploitation_reference","scanner_priority_review"))
        obs=r["observations"]
        require(isinstance(obs,list) and len(obs)<=2 and all(isinstance(x,str) and x in OBSERVATIONS for x in obs)
                and len(set(obs))==len(obs))
        for field,limit in (("citation_ids",9),("catalog_receipts",72)):
            values=r[field]
            require(isinstance(values,list) and len(values)<=limit and all(isinstance(x,str) and HASH.fullmatch(x) for x in values)
                    and len(set(values))==len(values))
        observed=r["semantic_status"]=="syntactic_observation"
        require(observed==bool(obs) and observed==bool(r["citation_ids"]))
        if c["restricted"]:
            require(r["semantic_status"]=="restricted")
        if c["kind"]=="dependency_observation":
            require(not observed and r["guidance"]=="dependency")
    return body,cases


def visible(envelope,report,restricted_paths):
    """Reapply current same-revision secret restrictions on every read."""
    body,cases=validate(envelope,report)
    rows=[]
    for r in body["cases"]:
        c=cases[r["id"]]
        restricted=c["restricted"] or bool(c["paths"]&restricted_paths)
        row=dict(r,kind=c["kind"],priority=c["priority"],requirement=c["requirement"],
                 legacy_case=c["legacy_case"],review_required=True,applicability="not_assessed")
        if restricted:
            row.update(semantic_status="restricted",observations=[],citation_ids=[],guidance="secret")
            if "dependency_intelligence" in row:
                row["dependency_intelligence"]={"status":"restricted","applicability":"not_assessed","review_required":True}
        row["guidance_text"]=GUIDANCE[row["guidance"]]
        rows.append(row)
    # The original digest identifies the stored receipt, not this redacted view.
    return {"receipt_sha256":envelope["sha256"],"repo":body["repo"],"commit":body["commit"],
            "snapshot":body["snapshot"],"total_cases":body["total_cases"],"deferred_cases":body["deferred_cases"],
            "cases":rows,"review_required":True,"publisher_claims_not_independently_verified":True}
