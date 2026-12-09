"""Opt-in read-only GitHub PR currentness check on a trusted operator machine.

This checks a point in time, not scanner provenance, authorization, or a
guarantee that GitHub cannot change before the local transaction commits.
Raw remote metadata is never persisted or returned.
"""
import argparse
import os
from datetime import datetime, timezone
import http.client
import json
import re
import ssl
import time

HOST = "api.github.com"
API_VERSION = "2026-03-10"
MAX_BODY = 2 * 1024 * 1024
FIELDS = ("repo", "number", "pr_id", "repository_id", "base_tip", "head", "draft")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SHA = re.compile(r"[0-9a-f]{40}")


class RemotePRCheckError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise RemotePRCheckError(message)


def positive(value):
    return type(value) is int and 0 < value <= 2**63 - 1


def scope(pr):
    require(isinstance(pr, dict) and all(k in pr for k in FIELDS),
            "Incomplete expected PR identity")
    result = {k: pr[k] for k in FIELDS}
    repo = result["repo"]
    require(isinstance(repo, str) and len(repo) <= 200 and REPO.fullmatch(repo)
            and all(x not in (".", "..") for x in repo.split("/"))
            and all(positive(result[k]) for k in ("number", "pr_id", "repository_id"))
            and all(isinstance(result[k], str) and SHA.fullmatch(result[k])
                    for k in ("base_tip", "head"))
            and result["base_tip"] != result["head"]
            and type(result["draft"]) is bool,
            "Invalid expected PR identity")
    return result


def match_current(expected, doc):
    expected = scope(expected)
    require(isinstance(doc, dict) and doc.get("state") == "open"
            and positive(doc.get("id")) and doc["id"] == expected["pr_id"]
            and positive(doc.get("number")) and doc["number"] == expected["number"]
            and type(doc.get("draft")) is bool and doc["draft"] == expected["draft"],
            "Remote PR identity or state changed")
    for side, field in (("base", "base_tip"), ("head", "head")):
        row = doc.get(side)
        require(isinstance(row, dict) and isinstance(row.get("repo"), dict),
                "Remote PR repository unavailable")
        repo = row["repo"]
        require(positive(repo.get("id")) and repo["id"] == expected["repository_id"]
                and repo.get("full_name") == expected["repo"]
                and row.get("sha") == expected[field],
                "Remote PR repository or revision changed")
    return expected


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate remote JSON key")
        result[key] = value
    return result


def fetch_current(expected, token=None):
    expected = scope(expected)
    headers = {"Accept": "application/vnd.github+json", "Accept-Encoding": "identity",
               "X-GitHub-Api-Version": API_VERSION, "User-Agent": "penguin-pr-currentness",
               "Cache-Control": "no-cache"}
    if token is not None:
        require(isinstance(token, str) and 0 < len(token) <= 4096
                and all(33 <= ord(c) <= 126 for c in token), "Invalid GitHub credential")
        headers["Authorization"] = "Bearer " + token
    connection = None
    try:
        connection = http.client.HTTPSConnection(HOST, 443, timeout=10,
                                                  context=ssl.create_default_context())
        deadline = time.monotonic() + 30
        connection.request("GET", "/repos/{}/pulls/{}".format(expected["repo"], expected["number"]),
                           headers=headers)
        with connection.getresponse() as response:
            require(response.status == 200, "GitHub PR read refused or unavailable")
            require((response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
                    in ("application/json", "application/vnd.github+json")
                    and (response.getheader("Content-Encoding") or "identity").lower() == "identity",
                    "Unexpected GitHub response format")
            size = response.getheader("Content-Length")
            require(size is None or (size.isascii() and size.isdecimal() and len(size) <= 10
                                     and 0 < int(size) <= MAX_BODY),
                    "GitHub response exceeds byte budget")
            body = bytearray()
            while True:
                require(time.monotonic() < deadline, "GitHub response deadline exceeded")
                chunk = response.read1(min(65536, MAX_BODY - len(body) + 1))
                if not chunk:
                    break
                body.extend(chunk)
                require(len(body) <= MAX_BODY, "GitHub response exceeds byte budget")
            require(time.monotonic() < deadline and (size is None or len(body) == int(size)),
                    "Incomplete GitHub response")
        return json.loads(body, object_pairs_hook=unique_object)
    except RemotePRCheckError:
        raise
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        raise RemotePRCheckError("GitHub PR read failed") from None
    finally:
        if connection is not None:
            connection.close()


def check_current(dossier, token=None):
    require(isinstance(dossier, dict) and dossier.get("schema") == "appsec.pr-review-dossier.v1",
            "Sealed PR dossier required")
    expected = scope(dossier.get("pr"))
    return currentness_receipt(expected, fetch_current(expected, token))


def currentness_receipt(expected, doc):
    matched = match_current(expected, doc)
    return {"schema": "appsec.github-pr-currentness.v1", "status": "matched_at_check",
            "checked_at": datetime.now(timezone.utc).isoformat(), "pr": matched,
            "source": HOST, "api_version": API_VERSION, "remote_attestation": False,
            "production_approved": False, "limitations": ["point_in_time_only",
                "not_scanner_attestation", "not_merge_authorization"]}


def probe(expected, token=None):
    """Live transport acceptance against an independently supplied identity.

    One GET. Verify exact match, then exercise stale-head rejection against
    those same bytes. No scanner work, admission, PR mutation or raw storage.
    """
    expected = scope(expected)
    doc = fetch_current(expected, token)
    match_current(expected, doc)
    stale = dict(expected, head=("0" if expected["head"][0] != "0" else "1") + expected["head"][1:])
    if stale["head"] == expected["base_tip"]:
        stale["head"] = ("2" if expected["head"][0] != "2" else "3") + expected["head"][1:]
    try:
        match_current(stale, doc)
    except RemotePRCheckError:
        pass
    else:
        raise RemotePRCheckError("Stale identity unexpectedly matched")
    return {"schema": "appsec.github-pr-probe.v1", "status": "live_read_verified",
            "checked_at": datetime.now(timezone.utc).isoformat(), "pr": expected,
            "api_version": API_VERSION, "remote_reads": 1, "external_writes": 0,
            "stale_head_rejected_against_live_response": True,
            "scanner_invocations": 0, "remote_attestation": False,
            "production_approved": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--number", type=int, required=True)
    parser.add_argument("--pr-id", type=int, required=True)
    parser.add_argument("--repository-id", type=int, required=True)
    parser.add_argument("--base-tip", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--draft", action="store_true")
    args = parser.parse_args()
    try:
        result = probe(vars(args), os.environ.get("APPSEC_GITHUB_TOKEN") or None)
    except RemotePRCheckError as exc:
        print(json.dumps({"schema": "appsec.github-pr-probe.v1", "status": "incomplete",
                          "reason": str(exc), "external_writes": 0,
                          "production_approved": False}))
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
