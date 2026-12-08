"""Restricted secret-candidate report contract; never includes matched text."""
import re

RULE="secret-candidate"
MESSAGE="Potential secret exposure; restricted manual review required."


def validate_secret_row(row):
    allowed={"tool","rule","file","line","message","severity","state","raw_severity",
             "severity_source","result_kind","fingerprint","source_ref","location_index"}
    if (not set(row)<=allowed or row["rule"]!=RULE or row["message"]!=MESSAGE or
            row["severity"]!="warning" or type(row["line"]) is not int or row["line"]<1 or
            row.get("fingerprint",{})!={} or row.get("raw_severity","warning")!="warning" or
            row.get("result_kind","fail")!="fail" or row.get("severity_source","result")!="result" or
            row.get("state")!="Baseline unavailable"):
        raise ValueError("Invalid restricted secret observation")
    name=row["file"]
    if (not isinstance(name,str) or not name or len(name)>1024 or "\\" in name or
            any(p in ("",".","..") for p in name.split("/")) or any(ord(c)<32 or ord(c)==127 for c in name)):
        raise ValueError("Invalid restricted source path")
    return row


def restricted_files(report):
    return {row["file"] for row in report["findings"] if row["tool"]=="gitleaks"}


def restricted_finding(report,finding):
    paths=restricted_files(report)
    return any(row["tool"]=="gitleaks" or row["file"] in paths for row in finding["evidence"])


def validate_secret_sarif(doc):
    # Exactly the metadata-only projection plus the declared limited-scope diagnostic.
    if not isinstance(doc,dict) or set(doc)!={"version","runs"} or doc["version"]!="2.1.0":
        raise ValueError("Invalid restricted SARIF")
    runs=doc["runs"]
    if not isinstance(runs,list) or len(runs)!=1:
        raise ValueError("Invalid restricted SARIF")
    run=runs[0]
    expected_tool={"driver":{"name":"gitleaks","rules":[{"id":RULE,"defaultConfiguration":{"level":"warning"}}]}}
    expected_inv=[{"executionSuccessful":True,"toolExecutionNotifications":[
        {"level":"warning","message":{"text":"Selected tracked files only; repository-wide coverage not established."}}]}]
    if set(run)!={"tool","invocations","results"} or run["tool"]!=expected_tool or run["invocations"]!=expected_inv:
        raise ValueError("Invalid restricted SARIF")
    if not isinstance(run["results"],list) or len(run["results"])>10000:
        raise ValueError("Invalid restricted SARIF")
    for row in run["results"]:
        if set(row)!={"ruleId","level","message","locations"} or row["ruleId"]!=RULE or row["level"]!="warning" or row["message"]!={"text":MESSAGE}:
            raise ValueError("Invalid restricted SARIF result")
        locs=row["locations"]
        if not isinstance(locs,list) or len(locs)!=1 or set(locs[0])!={"physicalLocation"}:
            raise ValueError("Invalid restricted location")
        loc=locs[0]["physicalLocation"]
        if set(loc)!={"artifactLocation","region"} or set(loc["artifactLocation"])!={"uri"} or set(loc["region"])!={"startLine","endLine"}:
            raise ValueError("Invalid restricted location")
        line,end=loc["region"]["startLine"],loc["region"]["endLine"]
        if type(line) is not int or type(end) is not int or not 1<=line<=end:
            raise ValueError("Invalid restricted location")
        validate_secret_row({"tool":"gitleaks","rule":RULE,"file":loc["artifactLocation"]["uri"],
            "line":line,"message":MESSAGE,"severity":"warning","state":"Baseline unavailable"})
    return doc
