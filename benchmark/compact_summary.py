"""Bounded metadata-only terminal projection; full evidence remains on disk."""
SECTIONS=("defectdojo","recovery","collaboration_recovery","release_rehearsal",
          "dojo_preflight","pr_readiness","container_smoke")


def compact(summary):
    tests=summary.get("tests",[])
    result={"engine_commit":summary.get("engine_commit"),"status":summary.get("status"),
            "tests_in_passing_suites":sum(r["tests"] for r in tests if r["status"]=="passed"),
            "tests_total":sum(r["tests"] for r in tests),
            "suites_passed":sum(r["status"]=="passed" for r in tests),
            "suites_total":len(tests),"skipped":sum(r["skipped"] for r in tests),
            "failed_suites":[r["suite"] for r in tests if r["status"]!="passed"],
            "model_requests":summary.get("model_requests"),
            "external_writes":summary.get("external_writes"),
            "production_approved":False}
    for key in SECTIONS:
        if key in summary:
            row=summary[key]
            result[key]={k:row[k] for k in ("status","phase","reason","events_before","events_after",
                "docker_cpus","docker_memory_bytes","host_free_bytes","checks") if k in row}
    if "release_evidence_failure" in summary:
        result["release_evidence_failure"]={"reason":summary["release_evidence_failure"].get("reason")}
    return result
