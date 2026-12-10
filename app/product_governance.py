"""Evidence-qualified review priority and fixed remediation guidance."""
import math

GUIDANCE={
    "dependency":"Check the exact installed package and affected range; assess the scanner-reported fixed version, upgrade in a test branch and re-scan.",
    "secret":"Restrict access, establish whether the credential is genuine, revoke or rotate if confirmed, and review history separately.",
    "digest":"Establish the digest's security purpose. For security-sensitive uses, select an appropriate modern primitive; password storage needs a dedicated password hashing scheme.",
    "sql":"Verify the trust boundary and use parameter binding for data values. Allowlist dynamic identifiers where binding is not supported.",
    "shell":"Verify command argument provenance; prefer an argument vector without a shell and constrain allowed commands.",
    "yaml":"Use a safe loader for untrusted data and validate the expected schema.",
    "pickle":"Do not deserialize untrusted pickle data; use a data-only format with schema validation.",
    "eval":"Avoid dynamic evaluation of untrusted input; use a constrained parser or explicit dispatch.",
    "tls":"Keep certificate and hostname verification enabled; configure the appropriate trust store.",
    "temp":"Use securely created temporary files with exclusive creation and appropriate permissions.",
    "assert":"Do not rely on assertions for authorization or mandatory input validation; use explicit checks.",
    "cipher":"Determine the security requirement and replace legacy encryption with an appropriate authenticated encryption design.",
    "print":"Check diagnostic output for sensitive data; use controlled logging with redaction.",
    "urlopen":"Verify URL provenance, allowed schemes and destinations, redirects and the network trust boundary; a named call alone does not establish unsafe access.",
    "password_literal":"Review locally whether the password-like literal is a placeholder, comparison or real credential; never disclose it. Rotate a confirmed exposed credential.",
    "docker_user":"Check the effective image user and deployment overrides; use an appropriate non-root identity and least privilege. A stage without USER may inherit an image user.",
    "docker_healthcheck":"Check inherited image healthchecks and deployment probes. Add an appropriate healthcheck where required; absence of a stage directive is not proof of runtime unhealthiness.",
    "generic":"Verify the scanner claim, establish reachability and trust boundaries, remediate confirmed issues and re-scan."
}


def context(case,events):
    kev=[]; epss=[]; cvss=[]
    for e in events:
        # Exact catalog query only; linked records do not establish affected package.
        if e["relation"]:
            continue
        for r in e["records"]:
            ref={"id":r["id"],"source":r["source"],"receipt_id":e["receipt_id"]}
            if e["tool"]=="catalog.kev":
                kev.append(ref)
            if e["tool"]=="catalog.epss" and "probability" in r:
                epss.append(dict(ref,probability=r["probability"],date=r.get("date","")))
            if e["tool"]=="catalog.advisories":
                for m in r.get("cvss",[]):
                    cvss.append(dict(ref,metric_source=m["source"],metric_type=m["type"],
                                     version=m["version"],base_score=m["base_score"]))
    # Prioritize KEV candidates for human attention, not an automatic severity override.
    rank="known_exploitation_reference" if kev else "scanner_priority_review"
    return {"attention":rank,"kev_refs":kev,"epss_refs":epss,"cvss_refs":cvss,
            "applicability":"not_assessed","scanner_priority":case["priority"]}


def guidance(case,semantic):
    if any(e["tool"]=="gitleaks" for e in case["evidence"]):
        key="secret"
    elif case["kind"]=="dependency_observation":
        key="dependency"
    elif semantic["tool"]:
        key=semantic["tool"].rsplit(".",1)[-1]
    elif case["family"]=="hash-policy":
        key="digest"
    else:
        key="generic"
    if key not in GUIDANCE:
        key="generic"
    result={"code":key,"text":GUIDANCE[key],"verification_required":True}
    if key=="dependency":
        result["scanner_reported_fixed_version"]=case["package"]["fixed_version"]
    return result
