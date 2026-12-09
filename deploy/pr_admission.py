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
from app.pr_remote import check_current
from app.product_runtime import private_db
import store
from pr_store import admit


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--admit-private",action="store_true",required=True,
                   help="Authorize local storage of private scanner report contents")
    p.add_argument("--require-current-github",action="store_true",
                   help="Read GitHub and reject stale PR identity before local admission")
    a=p.parse_args()
    os.umask(0o077)
    # Verify all inputs before opening the destination for mutation.
    dossier,reports=load_completed(a.job,a.repo,a.number,a.head)
    remote=check_current(dossier,os.environ.get("APPSEC_GITHUB_TOKEN") or None) if a.require_current_github else None
    store.DB=private_db(a.database.absolute())
    result=admit(dossier,reports,currentness=remote)
    if remote is not None:
        result["github_currentness"]=remote
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
