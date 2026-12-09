"""Local-only trusted PR admission. There is deliberately no upload HTTP route.

The caller verifies a sealed private worker job before entering this function.
Raw ordinary reports remain confined to an explicitly selected private database.
The PR index stores metadata only; no scanner execution or network access.
"""
from datetime import datetime, timezone
import hashlib
import json
import re
from store import database,publish,secret_paths
from product_review_api import table as receipt_table
from product_receipt import encode,validate,binding

LABELS=("restricted","ordinary")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS pr_reviews (
        id TEXT PRIMARY KEY, repo TEXT NOT NULL, number INTEGER NOT NULL,
        head TEXT NOT NULL, restricted_run TEXT NOT NULL, ordinary_run TEXT NOT NULL,
        body TEXT NOT NULL, recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
    db.execute("CREATE INDEX IF NOT EXISTS pr_review_history ON pr_reviews(repo,number,head)")


def currentness_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS pr_currentness (
        pr_review TEXT NOT NULL, digest TEXT NOT NULL, body TEXT NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(pr_review,digest))""")


def validate_currentness(dossier, receipt):
    """Validate the local operator's bounded receipt; never attest its origin."""
    require(isinstance(receipt,dict) and set(receipt)=={
        "schema","status","checked_at","pr","source","api_version",
        "remote_attestation","production_approved","limitations"
    },"Invalid currentness receipt fields")
    require(receipt["schema"]=="appsec.github-pr-currentness.v1" and
            receipt["status"]=="matched_at_check" and receipt["source"]=="api.github.com" and
            receipt["api_version"]=="2026-03-10" and
            receipt["remote_attestation"] is False and receipt["production_approved"] is False and
            receipt["limitations"]==["point_in_time_only","not_scanner_attestation","not_merge_authorization"],
            "Invalid currentness receipt semantics")
    keys=("repo","number","pr_id","repository_id","base_tip","head","draft")
    expected={k:dossier["pr"][k] for k in keys}
    pr=receipt["pr"]
    require(isinstance(pr,dict) and set(pr)==set(keys) and
            all(type(pr[k]) is type(expected[k]) and pr[k]==expected[k] for k in keys),
            "Currentness receipt identity mismatch")
    stamp=receipt["checked_at"]
    require(isinstance(stamp,str) and len(stamp)<=40 and
            re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\+00:00",stamp),
            "UTC currentness timestamp required")
    checked=datetime.fromisoformat(stamp)
    # Freshness is required only on new admission, not on historical read.
    age=(datetime.now(timezone.utc)-checked).total_seconds()
    require(-5<=age<=120,"Currentness receipt expired or future dated")
    raw=encode(receipt)
    require(len(raw)<=4096,"Currentness receipt exceeds budget")
    return hashlib.sha256(raw).hexdigest(),raw.decode()


def admit(dossier,reports,*,currentness=None):
    require(dossier.get("schema")=="appsec.pr-review-dossier.v1" and dossier.get("review_required") is True
            and dossier.get("production_approved") is False and set(reports)==set(LABELS),
            "Invalid sealed PR dossier")
    pr=dossier["pr"]
    require(isinstance(pr["repo"],str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",pr["repo"])
            and type(pr["number"]) is int and pr["number"]>0 and re.fullmatch(r"[0-9a-f]{40}",pr["head"]),
            "Invalid PR identity")
    require(reports["restricted"][0]["tools"]=={"gitleaks":"incomplete"} and
            "gitleaks" not in reports["ordinary"][0]["tools"],"Restricted and ordinary reports must remain separate")
    for label in LABELS:
        report,envelope=reports[label]
        require(report["repo"]==pr["repo"] and report["commit"]==pr["head"],"PR report scope mismatch")
        validate(envelope,report)
        require(dossier["reports"][label]["receipt_digest"]==envelope["sha256"]
                and dossier["reports"][label]["bundle_sha256"]==envelope["receipt"]["bundle_sha256"],
                "PR receipt identity mismatch")
    evidence=validate_currentness(dossier,currentness) if currentness is not None else None
    ident=hashlib.sha256(encode(dossier)).hexdigest()
    # Admission is all-or-nothing: reports, both review receipts and index entry
    # share this transaction. No remote transport or automatic human decision.
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        table(db);receipt_table(db)
        previous=db.execute("SELECT body,restricted_run,ordinary_run FROM pr_reviews WHERE id=?",(ident,)).fetchone()
        run_ids={}
        for label in LABELS:
            report,envelope=reports[label]
            key=publish(report,db=db)
            stored=json.loads(db.execute("SELECT body FROM reports WHERE id=?",(key,)).fetchone()[0])
            require(binding(stored)==binding(report),"Stored report binding mismatch")
            body,cases=validate(envelope,stored)
            restricted=secret_paths(stored,db)
            for row in body["cases"]:
                require(not(cases[row["id"]]["paths"]&restricted and row["semantic_status"]=="syntactic_observation"),
                        "Restricted source evidence cannot be admitted")
            raw=encode(envelope).decode()
            db.execute("INSERT OR IGNORE INTO product_reviews(run,digest,body,publisher) VALUES(?,?,?,?)",
                       (key,envelope["sha256"],raw,"local-pr-operator"))
            require(db.execute("SELECT body FROM product_reviews WHERE run=? AND digest=?",
                               (key,envelope["sha256"])).fetchone()[0]==raw,"Existing receipt differs")
            run_ids[label]=key
        row=dict(dossier,id=ident,run_ids=run_ids,admission="trusted_local_operator",
                 remote_attestation=False)
        raw=encode(row).decode()
        if previous:
            require(previous==(raw,run_ids["restricted"],run_ids["ordinary"]),"Existing PR admission differs")
        else:
            db.execute("INSERT INTO pr_reviews(id,repo,number,head,restricted_run,ordinary_run,body) VALUES(?,?,?,?,?,?,?)",
                       (ident,pr["repo"],pr["number"],pr["head"],run_ids["restricted"],run_ids["ordinary"],raw))
        if evidence is not None:
            currentness_table(db)
            checksum,body=evidence
            db.execute("INSERT OR IGNORE INTO pr_currentness(pr_review,digest,body) VALUES(?,?,?)",
                       (ident,checksum,body))
            require(db.execute("SELECT body FROM pr_currentness WHERE pr_review=? AND digest=?",
                               (ident,checksum)).fetchone()[0]==body,"Currentness receipt conflict")
    return {"id":ident,"run_ids":run_ids,"replayed":previous is not None,
            "currentness_digest":evidence[0] if evidence is not None else None,
            "status":"admitted_private","review_required":True,"production_approved":False}
