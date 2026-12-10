"""Authored inputs only; no accepted catalog or operational report."""

import copy
from app.dependency_assessment import assess
from test_intelligence_r2 import COMPONENT, SCOPE, SNAPSHOT, osv, nvd, mapping


def request(rows=None, **changes):
    value = dict(
        component=copy.deepcopy(COMPONENT),
        records=copy.deepcopy(rows if rows is not None else [osv(matched=True)]),
        scope=copy.deepcopy(SCOPE),
        snapshot=SNAPSHOT,
        as_of="2026-12-10T00:00:00Z",
    )
    value.update(changes)
    return value


def pair(rows=None, **changes):
    inputs = request(rows, **changes)
    return inputs, assess(**inputs)


def conflicting():
    # Same exact CVE identity, one affected and one nonmatch; no alias guess.
    positive = osv("CVE-2026-1000", matched=True)
    negative = osv("CVE-2026-1000", matched=False)
    positive["source"] = "vendor:first"
    positive["format"] = "osv"
    negative["source"] = "vendor:second"
    negative["format"] = "osv"
    # OSV-only identities with exact same OSV ID are grouped by R3's supported rule.
    return pair([positive, negative])
