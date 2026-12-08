"""Freeze a disjoint public SQL cohort; optional isolated scanner evaluation.

No source or labels sent to providers. Labels are used only for cohort selection
and scoring; the original development cohort is excluded. Disjoint does not
prove nobody ever examined these public cases.
"""
import csv
import hashlib
import re
from .sqli_benchmark import select_cohort

SEED="appsec-sqli-disjoint-v1"

def select_disjoint(raw, per_class=20):
    if type(per_class) is not int or not 1<=per_class<=40:
        raise ValueError("Invalid cohort size")
    excluded=set(select_cohort(raw))
    groups={True:[],False:[]}
    for row in csv.reader(raw.decode("utf-8").splitlines()):
        if not row or row[0].startswith("#") or row[1]!="sqli":
            continue
        name=row[0]+".java"
        if name in excluded:
            continue
        if not re.fullmatch(r"BenchmarkTest[0-9]{5}\.java",name) or row[2] not in ("true","false") or row[3]!="89":
            raise ValueError("Invalid label")
        groups[row[2]=="true"].append(name)
    result={}
    for label,names in groups.items():
        if len(set(names))!=len(names) or len(names)<per_class:
            raise ValueError("Insufficient disjoint cases")
        ordered=sorted(names,key=lambda n:(hashlib.sha256((SEED+":"+n).encode()).hexdigest(),n))
        result.update({n:label for n in ordered[:per_class]})
    if set(result)&excluded:
        raise ValueError("Development overlap")
    return dict(sorted(result.items()))
