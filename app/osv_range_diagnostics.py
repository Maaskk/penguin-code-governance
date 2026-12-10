"""Bounded diagnosis of the existing OSV interval policy; no policy change."""
from functools import cmp_to_key

from .dependency_assessment import compare, interval_match

ERRORS=(ValueError,TypeError,KeyError,AttributeError)
CATEGORIES={
    "Invalid OSV events":"events_shape_or_budget",
    "Invalid OSV event":"event_shape_or_kind",
    "Overlapping intervals":"nested_introduction",
    "Zero introduction after interval":"zero_introduction_after_interval",
    "Overlapping or unordered intervals":"overlap_or_order",
    "Interval lacks introduction":"missing_introduction_or_zero_end",
    "Invalid interval bounds":"reversed_or_empty_interval",
}


def reordered_disjoint(events,installed,mode):
    """Counterfactual only: reorder individually valid closed, disjoint intervals.

    Do not repair overlapping ranges, unknown endpoints, limit events, open
    intervals, or malformed data. No candidate is admitted to assessment.
    """
    if not isinstance(events,list) or not 2<=len(events)<=1000 or len(events)%2:
        return None
    pairs=[]
    for i in range(0,len(events),2):
        start,end=events[i:i+2]
        if not (isinstance(start,dict) and set(start)=={"introduced"} and
                isinstance(end,dict) and len(end)==1 and next(iter(end)) in ("fixed","last_affected")):
            return None
        try:
            interval_match([start,end],installed,mode)
        except ERRORS:
            return None
        pairs.append((start,end))
    def order(a,b):
        x,y=a[0]["introduced"],b[0]["introduced"]
        if x=="0" or y=="0":
            return (y=="0")-(x=="0")
        return compare(x,y,mode)
    try:
        ordered=sorted(pairs,key=cmp_to_key(order))
        flattened=[event for pair in ordered for event in pair]
        if flattened==events:
            return None
        # The accepted validator still enforces the ordering and disjointness.
        outcome=interval_match(flattened,installed,mode)
    except ERRORS:
        return None
    return bool(outcome)


def explain_interval(events,installed,mode):
    try:
        interval_match(events,installed,mode)
    except ERRORS as exc:
        category=CATEGORIES.get(str(exc),"comparator_or_other_validation_failure")
    else:
        return {"category":"no_interval_failure","reorder_candidate":False,
                "hypothetical_range_result":None}
    if category=="comparator_or_other_validation_failure" and isinstance(events,list) and len(events)<=1000:
        for event in events:
            if not isinstance(event,dict) or len(event)!=1:
                continue
            key,value=next(iter(event.items()))
            if key not in ("introduced","fixed","last_affected","limit") or not isinstance(value,str) or value=="0":
                continue
            try:
                compare(value,value,mode)
            except ERRORS:
                category="comparator_rejected_bound"
                break
    candidate=reordered_disjoint(events,installed,mode) if category in (
        "overlap_or_order","zero_introduction_after_interval") else None
    return {"category":category,"reorder_candidate":candidate is not None,
            "hypothetical_range_result":("match" if candidate else "nonmatch") if candidate is not None else None}
