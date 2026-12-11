"""Admit a completed private PR job into an explicit private local workspace DB.

Run on a trusted engine checkout. Not an HTTP upload and not a VPS deployment.
"""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"app"),str(ROOT/"deploy")]
from app.product_pr import load_completed
from app.pr_intake import read_metadata
from app.trusted_pr import publish_sealed
from app.pr_remote import check_current
from app.product_runtime import private_db
import store
from pr_store import admit


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--repo")
    p.add_argument("--number",type=int)
    p.add_argument("--head")
    p.add_argument("--admit-private",action="store_true",required=True,
                   help="Authorize local storage of private scanner report contents")
    p.add_argument("--require-current-github",action="store_true",
                   help="Read GitHub and reject stale PR identity before local admission")
    p.add_argument("--trusted-identity",type=Path,
                   help="Reviewer-approved JSON with exact PR identity, merge base and trusted worker digest")
    a=p.parse_args()
    os.umask(0o077)
    if a.trusted_identity is not None:
        if any(x is not None for x in (a.repo,a.number,a.head)) or a.require_current_github:
            p.error("--trusted-identity supplies exact scope and requires live currentness")
        try:
            expected=read_metadata(a.trusted_identity)
        except (OSError,ValueError) as exc:
            print(json.dumps({"status":"incomplete","phase":"approved_identity",
                              "reason":type(exc).__name__,"production_approved":False}))
            return 2
        result=publish_sealed(expected,a.job,a.database,consent=a.admit_private,
                              token=os.environ.get("APPSEC_GITHUB_TOKEN") or None)
        print(json.dumps(result,indent=2))
        return 0 if result["status"]=="admitted_current_at_check" else 2
    if a.repo is None or a.number is None or a.head is None:
        p.error("legacy admission requires --repo, --number and --head")
    # Verify all inputs before opening the destination for mutation.
    dossier,reports=load_completed(a.job,a.repo,a.number,a.head)
    remote=check_current(dossier,os.environ.get("APPSEC_GITHUB_TOKEN") or None) if a.require_current_github else None
    store.DB=private_db(a.database.absolute())
    result=admit(dossier,reports,currentness=remote)
    if remote is not None:
        result["github_currentness"]=remote
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    raise SystemExit(main())
