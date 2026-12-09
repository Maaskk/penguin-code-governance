"""Revision-bound observation disappearance, never automatic fix or closure."""
from collections import defaultdict
from .operational_scan import require
from .durable_workflow import digest,encode


def compare(before,after,old_scan,new_scan):
    require(before["repo"]==after["repo"] and before["commit"]==old_scan["commit"]
            and after["commit"]==new_scan["commit"] and before["commit"]!=after["commit"],
            "Revision comparison scope mismatch")
    require(old_scan["policy"]==new_scan["policy"],"Comparison policy mismatch")
    require(old_scan["secret_scope"]==new_scan["secret_scope"],"Secret scope changed")
    def grouped(report):
        result=defaultdict(list)
        for row in report["findings"]:
            result[(row["tool"],row["rule"],row["file"])].append(row)
        return result
    old,new=grouped(before),grouped(after)
    results=[]
    for key,rows in sorted(old.items()):
        tool,rule,path=key
        newer=new.get(key,[])
        state="inconclusive"
        if len(rows)!=1 or len(newer)>1:
            state="ambiguous_occurrences"
        elif tool=="gitleaks":
            state="restricted_manual_review"
        elif tool in ("trivy","trivy-iac"):
            state="scanner_observation_still_reported" if newer else "dependency_or_config_review_required"
        elif (before["tools"].get(tool)=="complete" and after["tools"].get(tool)=="complete" and
              path in old_scan["selected"] and path in new_scan["selected"]):
            if newer:
                state="scanner_observation_still_reported"
            elif old_scan["selected"][path]!=new_scan["selected"][path]:
                state="not_reobserved_after_source_change"
        results.append({"tool":tool,"rule":rule,"path":path,"status":state,
                        "old_refs":[r["source_ref"] for r in rows],"new_refs":[r["source_ref"] for r in newer],
                        "review_required":True})
    return {"schema":"appsec.remediation-observations.v1","repo":before["repo"],
            "before":before["commit"],"after":after["commit"],"policy":old_scan["policy"],
            "observations":results,"automatic_closures":0,"review_required":True,
            "limitations":["same_tool_rule_path_not_semantic_identity","absence_not_fix_proof",
                           "scanner_scope_bounded","dependency_applicability_not_assessed","no_secret_validity_claim"]}
