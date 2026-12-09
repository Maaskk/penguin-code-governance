"""Consolidated accepted-synthetic DefectDojo pilot, literal loopback only.

No install, remote provisioning, arbitrary source export, or automatic retry.
Explicit consent to a disposable pre-existing instance and scope is mandatory.
"""
import argparse
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from .product_dojo import (TOOLS, build_plan, scope_check, send_once, reconcile,
                           get_scope_record, get_record, transport, require)


def local_endpoint(base):
    u = urlsplit(base)
    require(u.scheme in ("http", "https") and u.hostname in ("127.0.0.1", "::1")
            and u.port is not None and 1 <= u.port <= 65535 and not u.username
            and not u.password and not u.query and not u.fragment and u.path in ("", "/"),
            "Explicit literal loopback DefectDojo URL and port required")
    return base.rstrip("/")


def pilot(job, product, product_name, engagement, engagement_name, *,
          mode="dry_run", base=None, token=None, outbox=None, consent=False, reimport=False,
          read_scope=get_scope_record, read_import=get_record, send=transport):
    require(mode in ("dry_run", "check_scope", "execute") and type(reimport) is bool
            and (not reimport or mode == "execute"), "Invalid pilot mode")
    plans = [build_plan(job, tool, product, product_name, engagement, engagement_name)[0]
             for tool in TOOLS]
    result = {"schema": "appsec.dojo-local-pilot.v1", "status": "dry_run",
              "plans": [{"tool": p["payload"]["tool"], "sha256": p["sha256"],
                         "observations": p["payload"]["observations"]} for p in plans],
              "steps": [], "remote_reads_attempted": 0, "remote_writes_attempted": 0,
              "production_approved": False, "review_required": True,
              "limitations": ["accepted_synthetic_only", "local_disposable_instance_only",
                              "no_remote_artifact_attestation", "no_automatic_closure"]}
    if mode == "dry_run":
        return result
    require(consent is True, "Explicit disposable synthetic pilot consent required")
    base = local_endpoint(base)
    if mode == "execute":
        require(outbox is not None, "Shared private persistent outbox required")
    def read(reader, *args):
        result["remote_reads_attempted"] += 1
        return reader(*args)
    def scoped(*args):
        return read(read_scope, *args)
    def history(*args):
        return read(read_import, *args)
    def post(*args):
        result["remote_writes_attempted"] += 1
        return send(*args)
    result["status"] = "incomplete"
    seen_tests, seen_imports = set(), set()
    created_identity = {}
    try:
        # Validate every plan/destination before any writes. send_once also
        # checks destination immediately before its own durable reservation.
        for plan in plans:
            scope_check(base, token, plan["payload"], scoped)
        if mode == "check_scope":
            return dict(result, status="scope_verified")
        def execute(plan):
            p = plan["payload"]
            step = {"tool": p["tool"], "operation": p["operation"], "plan_sha256": plan["sha256"]}
            result["steps"].append(step)
            ack = send_once(outbox, base, token, job, plan, read_scope=scoped, send=post)
            step.update(outbox_status=ack["status"], replayed=ack["replayed"])
            require(ack["status"] == "acknowledged_needs_reconciliation", "Uncertain export; stop and reconcile manually")
            checked = reconcile(outbox, base, token, job, plan, read_scope=scoped, read_import=history)
            step["history"] = checked
            require(checked["status"] == "bound_history_observed", "Unverified or unexpected remote lifecycle")
            tid, iid = checked["test_id"], checked["test_import_id"]
            require(iid not in seen_imports, "Repeated remote import history ID")
            seen_imports.add(iid)
            counts = checked["action_counts"]
            identities = checked["action_identity_sha256"]
            # The import phase is deliberately strict: a fresh dedicated test
            # must have created exactly the accepted synthetic observations.
            if p["operation"] == "import":
                require(tid not in seen_tests and counts["created"] == p["observations"]
                        and counts["untouched"] == counts["closed"] == counts["reactivated"] == 0,
                        "Fresh test or expected created observations not established")
                seen_tests.add(tid)
                created_identity[tid] = identities["created"]
            else:
                require(tid == p["test"] and counts["created"] == counts["closed"] == counts["reactivated"] == 0
                        and counts["untouched"] == p["observations"]
                        and identities["untouched"] == created_identity[tid],
                        "Reimport did not preserve the exact original finding identities")
                step["finding_identity_preserved"] = True
            # Repeat exact plan against the same outbox and prove no POST.
            writes = result["remote_writes_attempted"]
            replay = send_once(outbox, base, token, job, plan, read_scope=scoped, send=post)
            require(replay["replayed"] and replay["remote_write_attempts_this_invocation"] == 0
                    and result["remote_writes_attempted"] == writes, "Outbox replay attempted another write")
            step["replay_zero_writes"] = True
            return tid
        imported = [(plan, execute(plan)) for plan in plans]
        if reimport:
            for plan, tid in imported:
                again, _ = build_plan(job, plan["payload"]["tool"], product, product_name,
                                      engagement, engagement_name, "reimport", tid)
                execute(again)
        result["status"] = "synthetic_lifecycle_verified" if reimport else "synthetic_import_verified"
    except Exception as exc:
        # Do not persist raw server replies or error strings (may contain secrets).
        result["reason"] = type(exc).__name__
        result["manual_review_required"] = True
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job", type=Path, required=True)
    p.add_argument("--product", type=int, required=True)
    p.add_argument("--product-name", required=True)
    p.add_argument("--engagement", type=int, required=True)
    p.add_argument("--engagement-name", required=True)
    p.add_argument("--outbox", type=Path)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--check-scope", action="store_true")
    g.add_argument("--execute", action="store_true")
    p.add_argument("--reimport", action="store_true")
    a = p.parse_args()
    os.umask(0o077)
    try:
        r = pilot(a.job, a.product, a.product_name, a.engagement, a.engagement_name,
                  mode="execute" if a.execute else "check_scope" if a.check_scope else "dry_run",
                  base=os.getenv("APPSEC_DOJO_BASE_URL"), token=os.getenv("APPSEC_DOJO_TOKEN"),
                  outbox=a.outbox, consent=os.getenv("APPSEC_DOJO_DISPOSABLE_PILOT_CONSENT") == "yes",
                  reimport=a.reimport)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        r = {"status": "incomplete", "reason": type(exc).__name__, "production_approved": False}
    print(json.dumps(r, indent=2))
    return 0 if r["status"] in ("dry_run", "scope_verified", "synthetic_import_verified",
                                 "synthetic_lifecycle_verified") else 2


if __name__ == "__main__":
    raise SystemExit(main())
