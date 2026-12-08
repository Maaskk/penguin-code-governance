"""Conservative pairing of verified Trivy JSON and converted SARIF.

Only one-to-one matches over the documented writer fields. A pair is a
representation link, not proof of vulnerability or affected version.
"""
from collections import defaultdict
import re

MESSAGE=re.compile(r"Package: ([^\r\n]+)\r?\nInstalled Version: ([^\r\n]+)\r?\nVulnerability ([^\r\n]+)\r?\nSeverity: (CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN)\r?\nFixed Version: ([^\r\n]*)\r?\nLink: [^\r\n]*")
LEVEL={"CRITICAL":"error","HIGH":"error","MEDIUM":"warning","LOW":"note","UNKNOWN":"note"}


def path_key(value):
    if not isinstance(value,str):
        return None
    # Do not equate arbitrary absolute paths, encoded paths, or package paths.
    value=value.removeprefix("file:///src/").removeprefix("/src/").removeprefix("./")
    if not value or len(value)>2048 or any(c in value for c in ("\\","%","?","#")):
        return None
    if any(p in ("",".","..") for p in value.split("/")) or any(ord(c)<32 for c in value):
        return None
    return value


def sarif_key(row):
    if row["tool"]!="trivy":
        return None
    m=MESSAGE.fullmatch(row["message"])
    if not m:
        return None
    name,version,ident,severity,fixed=m.groups()
    path=path_key(row["file"])
    if not path or row["rule"]!=ident or row["severity"]!=LEVEL[severity]:
        return None
    return path,ident,name,version,severity,fixed


def native_key(row):
    path=path_key(row["target"])
    p=row["package"]
    if not path or not p["name"] or not p["installed_version"]:
        return None
    return path,row["vulnerability_id"],p["name"],p["installed_version"],row["scanner_severity"],p["fixed_version"]


def pairs(reviews,inventory):
    if inventory["artifacts"]["trivy"]["status"]!="captured":
        return {}
    a,b=defaultdict(list),defaultdict(list)
    for r in reviews:
        # Multi-location, grouped or conflicting SARIF evidence stays separate.
        if len(r["evidence"])!=1:
            continue
        e=r["evidence"][0]
        k=sarif_key(e)
        if k is not None:
            a[k].append(r)
    for v in inventory["vulnerabilities"]:
        k=native_key(v)
        if k is not None:
            b[k].append(v)
    return {b[k][0]["source_ref"]:a[k][0] for k in a.keys()&b.keys()
            if len(a[k])==len(b[k])==1}
