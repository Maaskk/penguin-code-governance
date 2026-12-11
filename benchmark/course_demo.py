"""Read the admitted public SAST baseline through MCP and aggregate its cases."""
import argparse
import asyncio
import json
from app.course_analytics.sandbox import EXPRESSION, reference, run
from app.course_mcp.client import call, connect
from app.course_mcp.receipt import PUBLIC_DIGEST


async def read_public():
    rows, reviews = [], []
    async with connect() as session:
        page = await call(session,"list_review_cases",{"limit":8})
        if page["receipt_digest"] != PUBLIC_DIGEST or len(page["case_ids"]) != page["total"]:
            raise ValueError("incomplete_or_changed_snapshot")
        for i,case in enumerate(page["case_ids"],1):
            args = {"case_id":case,"expected_digest":PUBLIC_DIGEST}
            item = await call(session,"inspect_case_evidence",args)
            comparison = await call(session,"compare_scanner_levels",args)
            if (item["case_id"]!=case or item["levels"]!=comparison["levels"]
                or item["priority"]!=comparison["priority"] or item["review_required"] is not True):
                raise ValueError("inconsistent_case")
            evidence = {"insufficient_evidence":"unknown","syntactic_observation":"verified"}
            rows.append({"case":f"c{i:03d}","scanner_count":len(item["levels"]),
                         "disagreement":comparison["disagreement"],"evidence":evidence[item["source_status"]],
                         "asvs":{"insufficient_evidence":"unknown"}[item["asvs"]]})
            reviews.append({"case":case,"V1":{"levels":item["levels"],"priority":item["priority"]},
                            "V2":{"source_status":item["source_status"],"applicability":item["asvs"]},
                            "report_critique":None,"human_decision":None,"review_required":True})
    return rows,reviews


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sandbox",action="store_true")
    args=parser.parse_args()
    rows,reviews=asyncio.run(read_public())
    totals=run(rows,EXPRESSION) if args.sandbox else reference(rows)
    print(json.dumps({"receipt_digest":PUBLIC_DIGEST,"cases":reviews,"totals":totals,
                      "analytics":"docker" if args.sandbox else "local_reference"},indent=2))


if __name__ == "__main__":
    main()
