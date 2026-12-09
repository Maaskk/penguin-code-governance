"""Publish engine JSON or a GitHub Actions run to the private workspace."""
import argparse
import base64
import getpass
import json
import os
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request


def publish(base, run, username, password, payload, resource="executions"):
    if resource not in {"executions","pipelines","hosted-claims","delegations","product-reviews"}:
        raise ValueError("Unsupported publication resource")
    url = urllib.parse.urlsplit(base)
    if url.scheme not in {"https", "http"} or url.username or url.password or url.query or url.fragment:
        raise ValueError("Use a workspace HTTPS URL or loopback HTTP URL")
    if url.scheme == "http" and url.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("HTTP publishing is restricted to loopback")
    endpoint = base.rstrip("/") + "/api/workspace/" + urllib.parse.quote(run, safe="") + "/" + resource
    auth = base64.b64encode((username+":"+password).encode()).decode()
    request = urllib.request.Request(endpoint, data=json.dumps(payload).encode(),
        headers={"Authorization":"Basic "+auth, "Content-Type":"application/json"})
    # Disable redirects so authentication never follows an unexpected destination.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    with urllib.request.build_opener(NoRedirect,urllib.request.ProxyHandler({})).open(request, timeout=30) as response:
        raw=response.read(262145)
        if len(raw)>262144:
            raise ValueError("Publication reply exceeds limit")
        return json.loads(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url")
    parser.add_argument("run")
    parser.add_argument("input", type=Path, help="Engine result or GitHub Actions API run JSON")
    parser.add_argument("--username", required=True)
    parser.add_argument("--expected-version", required=True, type=int)
    parser.add_argument("--execution-id")
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument("--pipeline", action="store_true")
    kind.add_argument("--hosted-claim", action="store_true")
    kind.add_argument("--delegation", action="store_true")
    kind.add_argument("--product-review", action="store_true")
    args = parser.parse_args()
    if args.input.stat().st_size > 262144:
        parser.error("Receipt exceeds 256 KiB")
    result = json.loads(args.input.read_text(encoding="utf-8"))
    if args.product_review:
        if args.expected_version != 0:
            parser.error("Product review receipts are immutable; use --expected-version 0")
        body=result
        resource="product-reviews"
    elif args.delegation:
        if args.expected_version != 0:
            parser.error("Delegation receipts are immutable; use --expected-version 0")
        body = result
        resource = "delegations"
    elif args.hosted_claim:
        if args.expected_version != 0:
            parser.error("Hosted claim receipts are immutable; use --expected-version 0")
        body = result
        resource = "hosted-claims"
    elif args.pipeline:
        body = dict(schema_version=1, id=result["id"], attempt=result["run_attempt"],
                    repo=result["repository"]["full_name"],
                    commit=result["head_sha"], status=result["status"],
                    conclusion=result["conclusion"], expected_version=args.expected_version)
        resource = "pipelines"
    else:
        if not args.execution_id:
            parser.error("--execution-id is required for engine results")
        body = dict(schema_version=1, execution_id=args.execution_id,
                    expected_version=args.expected_version, result=result)
        resource = "executions"
    password = os.getenv("REVIEW_PUBLISH_PASSWORD") or getpass.getpass("Publisher password: ")
    try:
        print(json.dumps(publish(args.base_url,args.run,args.username,password,body,resource)))
    except urllib.error.HTTPError as error:
        parser.exit(1, "Publication rejected (HTTP "+str(error.code)+"). Check authorization and expected version.\n")


if __name__ == "__main__":
    main()

