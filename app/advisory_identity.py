"""Aggregate only records sharing a supported identifier or attributed OSV alias."""

import re
import json
from .vulnerability_catalog import require


def group_results(results, records):
    keys = []
    evidence = []
    nvd_ids = {
        row["id"]
        for row in results
        if row["format"] == "nvd" and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", row["id"])
    }
    for result, record in zip(results, records):
        ident = result["id"]
        key = ("source", result["source"], ident)
        proof = []
        if result["format"] == "nvd" and ident in nvd_ids:
            key = ("cve", ident)
            proof = [
                dict(
                    method="exact_cve_identifier",
                    source=result["source"],
                    record_sha256=result["record_sha256"],
                )
            ]
        elif result["format"] == "osv":
            key = ("osv", ident)
            if ident in nvd_ids and "withdrawn" not in record["record"]:
                key = ("cve", ident)
                proof = [
                    dict(
                        method="exact_cve_identifier",
                        source=result["source"],
                        record_sha256=result["record_sha256"],
                    )
                ]
            aliases = record["record"].get("aliases", [])
            if (
                isinstance(aliases, list)
                and len(aliases) <= 100
                and all(isinstance(a, str) for a in aliases)
            ):
                cves = {
                    a for a in aliases if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", a)
                }
                if (
                    len(cves) == 1
                    and cves <= nvd_ids
                    and not ("withdrawn" in record["record"])
                ):
                    key = ("cve", next(iter(cves)))
                    proof = [
                        dict(
                            method="source_declared_osv_alias",
                            alias=key[1],
                            source=result["source"],
                            record_sha256=result["record_sha256"],
                        )
                    ]
        keys.append(key)
        evidence.append(proof)
    groups = {}
    for index, (key, result, proof) in enumerate(zip(keys, results, evidence)):
        serialized = json.dumps(key, ensure_ascii=True, separators=(",", ":"))
        group = groups.setdefault(
            key,
            dict(
                id=serialized, identity_key=list(key), members=[], identity_evidence=[]
            ),
        )
        group["members"].append(index)
        group["identity_evidence"].extend(proof)
        result["group_id"] = group["id"]
    for group in groups.values():
        statuses = {results[i]["status"] for i in group["members"]}
        if {"affected_range_match", "evaluated_nonmatch"} <= statuses:
            status = "conflict"
        elif "affected_range_match" in statuses:
            status = "affected_range_match"
        elif "unknown" in statuses:
            status = "unknown"
        elif "evaluated_nonmatch" in statuses:
            status = "evaluated_nonmatch"
        else:
            status = "inactive_record"
        group["status"] = status
    counts = {
        status: sum(g["status"] == status for g in groups.values())
        for status in (
            "affected_range_match",
            "evaluated_nonmatch",
            "unknown",
            "conflict",
            "inactive_record",
        )
    }
    aggregate = next(
        (
            status
            for status in (
                "affected_range_match",
                "conflict",
                "unknown",
                "evaluated_nonmatch",
                "inactive_record",
            )
            if counts[status]
        ),
        "unknown",
    )
    for group in groups.values():
        group["identity_evidence"].sort(
            key=lambda item: json.dumps(item, sort_keys=True)
        )
    return [groups[k] for k in sorted(groups)], counts, aggregate
