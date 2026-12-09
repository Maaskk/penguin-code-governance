"""Offline source-specific dependency assessment. No scanner or reviewer mutation."""

from importlib.metadata import version as library_version
import hashlib
import json
import re

from packageurl import PackageURL
from packaging.utils import canonicalize_name
from packaging.version import Version as PythonVersion
from semantic_version import Version as SemVersion
from .cpe_snapshot import cpe_fields, encoded
from .vulnerability_catalog import require

POLICY = "dependency-assessment-subset-v1"
STATUS = {True: "affected_range_match", False: "evaluated_nonmatch", None: "unknown"}


def identity(component):
    original = component.get("purl")
    require(isinstance(original, str) and len(original) <= 2048, "Missing package URL")
    p = PackageURL.from_string(original)
    require(
        p.type in ("pypi", "npm", "maven") and p.version and not p.subpath,
        "Unsupported package identity",
    )
    require(not p.qualifiers, "Qualified package mapping requires policy")
    installed = component.get("version")
    require(
        isinstance(installed, str) and installed == p.version,
        "Installed version and PURL disagree",
    )
    if p.type == "pypi":
        require(not p.namespace, "Unexpected PyPI namespace")
        name = canonicalize_name(p.name)
    elif p.type == "npm":
        name = (p.namespace + "/" if p.namespace else "") + p.name
    else:
        require(bool(p.namespace), "Missing Maven namespace")
        name = p.namespace + ":" + p.name
    return dict(
        ecosystem={"pypi": "PyPI", "npm": "npm", "maven": "Maven"}[p.type],
        name=name,
        version=installed,
        original_purl=original,
        canonical_purl=p.to_string(),
    )


def compare(left, right, comparator):
    require(comparator in ("semver", "pep440"), "Unsupported version comparator")
    constructor = SemVersion if comparator == "semver" else PythonVersion
    a, b = constructor(left), constructor(right)
    if comparator == "semver":
        a, b = SemVersion(str(a).split("+")[0]), SemVersion(str(b).split("+")[0])
    return (a > b) - (a < b)


def interval_match(events, installed, comparator):
    compare(installed, installed, comparator)
    require(
        isinstance(events, list) and 0 < len(events) <= 1000,
        "Invalid OSV interval events",
    )
    opened, last, matched = None, None, False
    for event in events:
        require(isinstance(event, dict) and len(event) == 1, "Invalid OSV event")
        key, value = next(iter(event.items()))
        require(
            key in ("introduced", "fixed", "last_affected", "limit")
            and isinstance(value, str),
            "Unsupported OSV event",
        )
        if key == "introduced":
            require(opened is None, "Overlapping OSV intervals")
            if value != "0":
                compare(value, value, comparator)
                require(
                    last is None or compare(value, last, comparator) > 0,
                    "Unordered OSV intervals",
                )
            else:
                require(last is None, "Zero introduction after interval")
            opened = value
        else:
            require(opened is not None and value != "0", "Interval lacks introduction")
            compare(value, value, comparator)
            require(
                opened == "0"
                or compare(value, opened, comparator) > 0
                or (key == "last_affected" and compare(value, opened, comparator) == 0),
                "Invalid OSV boundaries",
            )
            start = opened == "0" or compare(installed, opened, comparator) >= 0
            end = compare(installed, value, comparator) <= (
                0 if key == "last_affected" else -1
            )
            matched |= start and end
            opened, last = None, value
    if opened is not None:
        matched |= opened == "0" or compare(installed, opened, comparator) >= 0
    return bool(matched)


def osv_status(component_identity, advisory):
    if advisory.get("withdrawn"):
        return "inactive_record", ["withdrawn"]
    affected = advisory.get("affected")
    if not isinstance(affected, list) or not affected:
        return "unknown", ["raw_affected_data_missing"]
    outcomes = []
    for entry in affected:
        if not isinstance(entry, dict):
            return "unknown", ["malformed_affected"]
        package = entry.get("package", {})
        if package.get("ecosystem") != component_identity["ecosystem"]:
            continue
        name = package.get("name")
        if component_identity["ecosystem"] == "PyPI" and isinstance(name, str):
            name = canonicalize_name(name)
        if name != component_identity["name"]:
            continue
        comparator = {"PyPI": "pep440", "npm": "semver"}.get(
            component_identity["ecosystem"]
        )
        if comparator is None:
            outcomes.append(None)
            continue
        installed = component_identity["version"]
        try:
            compare(installed, installed, comparator)
            versions = entry.get("versions", [])
            require(
                isinstance(versions, list)
                and all(isinstance(v, str) for v in versions),
                "Invalid OSV versions",
            )
            exact = installed in versions
            ranges = entry.get("ranges", [])
            require(isinstance(ranges, list), "Invalid OSV ranges")
            matches = []
            for r in ranges:
                supported = r.get("type") == "ECOSYSTEM" or (
                    r.get("type") == "SEMVER" and comparator == "semver"
                )
                matches.append(
                    interval_match(r["events"], installed, comparator)
                    if supported
                    else None
                )
            outcomes.append(
                True
                if exact or True in matches
                else None if None in matches or not ranges else False
            )
        except (ValueError, TypeError, KeyError):
            outcomes.append(None)
    if not outcomes:
        return "unknown", ["package_identity_not_established"]
    value = True if True in outcomes else None if None in outcomes else False
    return STATUS[value], [
        "osv_supported_range" if value is not None else "unsupported_or_invalid_range"
    ]


def logic(operator, values):
    require(operator in ("AND", "OR") and values, "Invalid configuration operator")
    if operator == "AND":
        return False if False in values else None if None in values else True
    return True if True in values else None if None in values else False


def cpe_match(criteria, target):
    left, right = cpe_fields(criteria), cpe_fields(target)
    results = []
    for a, b in zip(left, right):
        if a == "*":
            results.append(True)
        elif b == "*":
            results.append(None)
        elif a == "-" or b == "-":
            results.append(a == b)
        elif re.search(r"(?<!\\)[*?]", a + b):
            results.append(None)
        else:
            results.append(a.casefold() == b.casefold())
    return logic("AND", results)


def configuration(node, target, environment, comparator, depth=0):
    require(depth <= 12 and isinstance(node, dict), "Configuration nesting budget")
    values, targets = [], []
    for leaf in node.get("cpeMatch", []):
        require(type(leaf.get("vulnerable")) is bool, "Missing vulnerable flag")
        candidates = [target] if leaf["vulnerable"] else environment
        states = []
        for candidate in candidates:
            value = cpe_match(leaf["criteria"], candidate)
            bounds = [
                (key, leaf[key])
                for key in (
                    "versionStartIncluding",
                    "versionStartExcluding",
                    "versionEndIncluding",
                    "versionEndExcluding",
                )
                if key in leaf
            ]
            if bounds and value is not False:
                if comparator is None or cpe_fields(candidate)[3] in ("*", "-"):
                    value = None
                else:
                    start_keys = [k for k, _ in bounds if k.startswith("versionStart")]
                    end_keys = [k for k, _ in bounds if k.startswith("versionEnd")]
                    require(
                        len(start_keys) <= 1 and len(end_keys) <= 1,
                        "Conflicting configuration bounds",
                    )
                    if start_keys and end_keys:
                        require(
                            compare(leaf[start_keys[0]], leaf[end_keys[0]], comparator)
                            <= 0,
                            "Contradictory configuration bounds",
                        )
                    checks = []
                    for key, bound in bounds:
                        comparison = compare(
                            cpe_fields(candidate)[3], bound, comparator
                        )
                        checks.append(
                            comparison >= 0
                            if key == "versionStartIncluding"
                            else (
                                comparison > 0
                                if key == "versionStartExcluding"
                                else (
                                    comparison <= 0
                                    if key == "versionEndIncluding"
                                    else comparison < 0
                                )
                            )
                        )
                    value = logic("AND", [value, *checks])
            states.append(value)
        value = logic("OR", states) if states else None
        values.append(value)
        targets.append(value if leaf["vulnerable"] else False)
    for child in node.get("nodes", []):
        value, vulnerable = configuration(
            child, target, environment, comparator, depth + 1
        )
        values.append(value)
        targets.append(vulnerable)
    operator = node.get("operator", "OR")
    matched = logic(operator, values)
    vulnerable = logic("OR", targets)
    negate = node.get("negate", False)
    require(type(negate) is bool, "Invalid negation")
    if negate:
        matched = None if matched is None else not matched
        vulnerable = None  # Negation alone cannot establish a vulnerable target.
    return matched, logic("AND", [matched, vulnerable])


def nvd_status(advisory, target, environment, comparator=None):
    if (
        advisory.get("status", "").casefold() == "rejected"
        or advisory.get("vulnStatus", "").casefold() == "rejected"
    ):
        return "inactive_record", ["rejected"]
    if (
        advisory.get("configurations_retained") is not True
        or not advisory.get("configurations")
        or not target
    ):
        return "unknown", ["complete_configuration_or_target_missing"]
    try:
        results = [
            configuration(n, target, environment, comparator)
            for n in advisory["configurations"]
        ]
        conditions = logic("OR", [v for v, _ in results])
        vulnerable = logic("OR", [v for _, v in results])
        # A matching contextual platform alone is insufficient.
        if vulnerable is True:
            return "affected_range_match", ["configuration_and_vulnerable_target_match"]
        if conditions is False and any(
            relevant_target(n, target) for n in advisory["configurations"]
        ):
            return "evaluated_nonmatch", ["complete_relevant_configuration_nonmatch"]
        if vulnerable is False or conditions is None:
            return "unknown", ["target_or_environment_not_established"]
        return "unknown", ["configuration_unresolved"]
    except (ValueError, TypeError, KeyError):
        return "unknown", ["unsupported_or_invalid_configuration"]


def relevant_target(node, target, depth=0):
    require(depth <= 12 and isinstance(node, dict), "Configuration nesting budget")
    if node.get("negate"):
        return False
    for leaf in node.get("cpeMatch", []):
        if leaf.get("vulnerable") is True:
            fields = list(cpe_fields(leaf["criteria"]))
            fields[3] = "*"
            if cpe_match("cpe:2.3:" + ":".join(fields), target) is True:
                return True
    return any(
        relevant_target(child, target, depth + 1) for child in node.get("nodes", [])
    )


def evaluation_trace(source, record, ident, target, environment, comparator):
    if source == "osv":
        return (
            [
                dict(
                    ecosystem=entry.get("package", {}).get("ecosystem"),
                    name=entry.get("package", {}).get("name"),
                    ranges=entry.get("ranges", []),
                    explicit_versions=entry.get("versions", []),
                )
                for entry in record.get("affected", [])
                if isinstance(entry, dict)
            ][:100]
            if isinstance(record.get("affected"), list)
            else []
        )
    traces = []
    if (
        record.get("configurations_retained") is True
        and target
        and isinstance(record.get("configurations"), list)
    ):
        for index, node in enumerate(record.get("configurations", [])[:100]):
            try:
                condition, vulnerable = configuration(
                    node, target, environment, comparator
                )
                traces.append(
                    dict(
                        configuration=index,
                        condition=condition,
                        vulnerable_target=vulnerable,
                    )
                )
            except (ValueError, TypeError, KeyError):
                traces.append(
                    dict(configuration=index, condition=None, vulnerable_target=None)
                )
    return traces


def assess(
    component,
    records,
    scope,
    snapshot,
    *,
    target_cpe=None,
    environment=None,
    comparator=None,
    catalog_database_sha256=None
):
    require(
        isinstance(component, dict) and isinstance(scope, dict),
        "Invalid assessment input",
    )
    require(
        set(scope) == {"repository", "revision", "inventory_sha256", "component_ref"},
        "Invalid assessment scope",
    )
    require(
        all(isinstance(v, str) and 0 < len(v) <= 2048 for v in scope.values()),
        "Invalid scope value",
    )
    require(
        re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", scope["revision"]),
        "Invalid revision",
    )
    require(
        re.fullmatch(r"[a-f0-9]{64}", scope["inventory_sha256"])
        and re.fullmatch(r"[a-f0-9]{64}", snapshot),
        "Invalid digest",
    )
    require(
        scope["component_ref"] == component.get("source_ref"),
        "Component reference mismatch",
    )
    require(
        isinstance(records, list)
        and len(records) <= 100
        and len(encoded(records)) <= 4 * 1024**2,
        "Record budget",
    )
    require(
        catalog_database_sha256 is None
        or re.fullmatch(r"[a-f0-9]{64}", catalog_database_sha256),
        "Invalid catalog file digest",
    )
    try:
        ident = identity(component)
    except (ValueError, TypeError, KeyError):
        ident = None
    output = []
    for record in records:
        require(
            set(record) == {"source", "id", "record"}
            and isinstance(record["record"], dict),
            "Invalid attributed record",
        )
        require(
            record["source"] in ("osv", "nvd") and isinstance(record["id"], str),
            "Unsupported source",
        )
        require(
            record["id"] == record["record"].get("id"), "Advisory identity mismatch"
        )
        if ident is None:
            status, reasons = "unknown", ["component_identity_unknown"]
        elif record["source"] == "osv":
            status, reasons = osv_status(ident, record["record"])
        else:
            status, reasons = nvd_status(
                record["record"], target_cpe, environment or [], comparator
            )
        output.append(
            dict(
                source=record["source"],
                id=record["id"],
                record_sha256=hashlib.sha256(
                    encoded(record["record"]).encode()
                ).hexdigest(),
                status=status,
                reason_codes=reasons,
                trace=evaluation_trace(
                    record["source"],
                    record["record"],
                    ident,
                    target_cpe,
                    environment or [],
                    comparator,
                ),
            )
        )
    active = {r["status"] for r in output}
    aggregate = (
        "conflict"
        if {"affected_range_match", "evaluated_nonmatch"} <= active
        else (
            "unknown"
            if "unknown" in active or not active
            else (
                "affected_range_match"
                if "affected_range_match" in active
                else (
                    "evaluated_nonmatch"
                    if "evaluated_nonmatch" in active
                    else "inactive_record"
                )
            )
        )
    )
    result = dict(
        schema="appsec.dependency-assessment.v1",
        scope=scope,
        catalog_snapshot=snapshot,
        catalog_database_sha256=catalog_database_sha256,
        policy=POLICY,
        comparators={
            name: library_version(name)
            for name in ("packaging", "semantic-version", "packageurl-python")
        },
        input_sha256=hashlib.sha256(
            encoded(
                dict(
                    component=component,
                    records=records,
                    target_cpe=target_cpe,
                    environment=environment or [],
                    comparator=comparator,
                )
            ).encode()
        ).hexdigest(),
        identity=ident,
        advisory_results=output,
        aggregate=aggregate,
        review_required=True,
        limitations=[
            "no_exploitability_or_remediation_verdict",
            "explicit_component_and_source_inputs",
            "maven_ordering_and_git_ranges_unsupported",
        ],
    )
    require(len(encoded(result).encode()) <= 4 * 1024**2, "Assessment output budget")
    return dict(
        sha256=hashlib.sha256(encoded(result).encode()).hexdigest(), assessment=result
    )


def verify(receipt, component, records, scope, snapshot, **context):
    return receipt == assess(component, records, scope, snapshot, **context)
