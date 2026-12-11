"""Isolated course runtime. MCP data, optional Docker and exact report checks."""
import argparse
import asyncio
import json
import signal

from app.course_analytics.evaluation import Observation, Reference, Report, score
from app.course_analytics.sandbox import EXPRESSION, reference, run
from app.course_mcp.receipt import PUBLIC_FILE, PUBLIC_DIGEST, project
from benchmark.course_demo import read_public


def evaluate_reports():
    receipt=json.loads(PUBLIC_FILE.read_bytes())
    project(receipt)
    totals={"V1":{"failures":0,"measured":0,"unjudged":0},
            "V2":{"failures":0,"measured":0,"unjudged":0}}
    for row in receipt["rows"]:
        observations=[Observation(scanner=o["tool"],level=o["severity"],
                      ref="artifact."+str(i)) for i,o in enumerate(row["V1"]["scanner_observations"])]
        ref=Reference(case=row["case"],revision=receipt["commit"],observations=observations,
                      citations=row["V2"]["citation_ids"],supported_mapping=None,
                      abstention_reason="purpose_unresolved")
        for version in ("V1","V2"):
            revised=version=="V2"
            report=Report(schema_version="course.report.v1",case=row["case"],revision=receipt["commit"],
                          observations=observations,citations=row["V2"]["citation_ids"] if revised else [],
                          mapping=None,abstention_reason="purpose_unresolved" if revised else None,
                          decision=None,review_required=True,
                          explanation="Original scanner levels disagree.",
                          uncertainty="Purpose remains unresolved." if revised else "")
            card=score(report,ref)
            totals[version]["failures"]+=card.failures
            totals[version]["measured"]+=card.measured
            totals[version]["unjudged"]+=card.missing
    return {"status":"objective_checks","provenance":"deterministic projection of pinned V1/V2 receipt",
            "reference":"retained public observations; applicability reason declared by baseline",
            "totals":totals,"independent_human_labels":False,"model_requests":0}


def stop(*_):
    raise SystemExit(1)


def main():
    signal.signal(signal.SIGTERM, stop)
    parser=argparse.ArgumentParser()
    parser.add_argument("--sandbox",action="store_true")
    args=parser.parse_args()
    rows,cases=asyncio.run(read_public())
    result={"receipt_digest":PUBLIC_DIGEST,"cases":cases,
            "totals":run(rows,EXPRESSION) if args.sandbox else reference(rows),
            "analytics":"docker" if args.sandbox else "local_reference",
            "reflection":evaluate_reports()}
    print(json.dumps(result))


if __name__=="__main__":
    main()
