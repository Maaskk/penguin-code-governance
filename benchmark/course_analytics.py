"""Timed offline comparison over authored public rows, without model calls."""
import json
import time
from app.course_analytics.sandbox import EXPRESSION, IMAGE, reference, run

ROWS = [
    {"case":"c001","scanner_count":2,"disagreement":True,"evidence":"verified","asvs":"unknown"},
    {"case":"c002","scanner_count":1,"disagreement":False,"evidence":"unknown","asvs":"unknown"},
    {"case":"c003","scanner_count":2,"disagreement":True,"evidence":"unknown","asvs":"mapped"},
]


def measure():
    t = time.perf_counter()
    expected = reference(ROWS)
    baseline = time.perf_counter()-t
    t = time.perf_counter()
    try:
        run(ROWS, EXPRESSION.replace('r["disagreement"]','r["missing"]'))
    except ValueError as exc:
        if str(exc) != "script_failed":
            raise
    else:
        raise RuntimeError("expected authored failure")
    failed = time.perf_counter()-t
    t = time.perf_counter()
    result = run(ROWS, EXPRESSION)
    return {"provenance":"authored public table and expressions", "rows":len(ROWS),
            "baseline":{"tool_calls":3,"seconds":baseline,"result":expected},
            "code_action":{"tool_calls":1,"seconds":time.perf_counter()-t,"result":result},
            "separate_failed_trial":{"feedback":"script_failed","seconds":failed},
            "script_revision":"replaced unknown column with disagreement after definite failure",
            "image":IMAGE, "model_calls":0,"token_usage":None}


if __name__ == "__main__":
    print(json.dumps(measure(),indent=2))
