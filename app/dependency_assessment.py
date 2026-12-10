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

POLICY = "dependency-assessment-identity-time-v3"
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
    require(isinstance(events, list) and 0 < len(events) <= 1000, "Invalid OSV events")
    opened = None
    endpoint = None
    previous_inclusive = False
    matched = False
    for event in events:
        require(isinstance(event, dict) and len(event) == 1, "Invalid OSV event")
        key, value = next(iter(event.items()))
        require(
            key in ("introduced", "fixed", "last_affected", "limit")
            and isinstance(value, str),
            "Invalid OSV event",
        )
        if key == "introduced":
            require(opened is None, "Overlapping intervals")
            if value == "0":
                require(endpoint is None, "Zero introduction after interval")
            else:
                compare(value, value, comparator)
                if endpoint is not None:
                    order = compare(value, endpoint, comparator)
                    require(
                        order > 0 or (order == 0 and not previous_inclusive),
                        "Overlapping or unordered intervals",
                    )
            opened = value
            continue
        require(opened is not None and value != "0", "Interval lacks introduction")
        order = 1 if opened == "0" else compare(value, opened, comparator)
        require(
            order > 0 or (order == 0 and key == "last_affected"),
            "Invalid interval bounds",
        )
        begins = opened == "0" or compare(installed, opened, comparator) >= 0
        end = compare(installed, value, comparator)
        matched |= begins and (end <= 0 if key == "last_affected" else end < 0)
        opened, endpoint = None, value
        previous_inclusive = key == "last_affected"
    if opened is not None:
        matched |= opened == "0" or compare(installed, opened, comparator) >= 0
    return bool(matched)


def strict_timestamp(value):
    """Bounded RFC3339 subset: explicit timezone, calendar validity, <=6 fractional digits."""
    from datetime import datetime

    require(
        isinstance(value, str)
        and len(value) <= 32
        and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
            value,
        )
        and not value.endswith("-00:00"),
        "Invalid explicit timestamp",
    )
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def osv_status(component_identity, advisory, *, as_of=None):
    if "withdrawn" in advisory:
        try:
            withdrawn = strict_timestamp(advisory["withdrawn"])
            cutoff = strict_timestamp(as_of) if as_of is not None else None
        except (ValueError, TypeError):
            return "unknown", ["invalid_withdrawal_date"]
        if cutoff is None:
            return "unknown", ["withdrawal_as_of_required"]
        if withdrawn > cutoff:
            return "unknown", ["withdrawal_after_as_of"]
        return "inactive_record", ["withdrawn"]
    if (
        advisory.get("affected_retained") is False
        or advisory.get("projection_complete") is False
    ):
        return "unknown", ["incomplete_affected_projection"]
    affected = advisory.get("affected")
    if not isinstance(affected, list) or not 0 < len(affected) <= 1000:
        return "unknown", ["raw_affected_data_missing"]
    outcomes = []
    try:
        for entry in affected:
            require(isinstance(entry, dict), "Invalid affected entry")
            package = entry.get("package")
            require(isinstance(package, dict), "Invalid affected package")
            require(
                isinstance(package.get("name"), str)
                and isinstance(package.get("ecosystem"), str),
                "Incomplete package identity",
            )
            name = (
                canonicalize_name(package["name"])
                if package["ecosystem"] == "PyPI"
                else package["name"]
            )
            if (
                package["ecosystem"] != component_identity["ecosystem"]
                or name != component_identity["name"]
            ):
                continue
            if "purl" in package:
                require(
                    package_purl_agrees(package["purl"], component_identity),
                    "Contradictory package PURL",
                )
            mode = {"PyPI": "pep440", "npm": "semver"}.get(
                component_identity["ecosystem"]
            )
            if mode is None:
                outcomes.append(None)
                continue
            installed = component_identity["version"]
            compare(installed, installed, mode)
            versions = entry.get("versions", [])
            ranges = entry.get("ranges", [])
            require(
                isinstance(versions, list)
                and len(versions) <= 10000
                and all(isinstance(v, str) and len(v) <= 256 for v in versions),
                "Invalid explicit versions",
            )
            require(isinstance(ranges, list) and len(ranges) <= 1000, "Invalid ranges")
            matches = []
            for interval in ranges:
                require(isinstance(interval, dict), "Invalid range")
                supported = interval.get("type") == "ECOSYSTEM" or (
                    interval.get("type") == "SEMVER" and mode == "semver"
                )
                matches.append(
                    interval_match(interval.get("events"), installed, mode)
                    if supported
                    else None
                )
            for version in versions:
                compare(version, version, mode)
            exact_version = any(
                compare(installed, version, mode) == 0 for version in versions
            )
            if exact_version or True in matches:
                outcomes.append(True)
            elif (
                None in matches
                or (not ranges and not versions)
                or entry.get("versions_complete") is False
            ):
                outcomes.append(None)
            else:
                outcomes.append(False)
    except (ValueError, TypeError, KeyError, AttributeError):
        return "unknown", ["malformed_or_contradictory_osv"]
    if not outcomes:
        return "unknown", ["package_identity_not_established"]
    outcome = True if True in outcomes else None if None in outcomes else False
    return STATUS[outcome], [
        (
            "supported_osv_evidence"
            if outcome is not None
            else "unsupported_or_incomplete_osv"
        )
    ]


def logic(operator, values):
    require(operator in ("AND", "OR") and values, "Invalid configuration operator")
    if operator == "AND":
        return False if False in values else None if None in values else True
    return True if True in values else None if None in values else False


def cpe_match(criteria, target):
    left, right = cpe_fields(criteria), cpe_fields(target)
    results = []

    def literal(value):
        chars = []
        offset = 0
        while offset < len(value):
            char = value[offset]
            if char == "\\":
                chars.append(value[offset + 1])
                offset += 2
                continue
            if char in "*?":
                return None
            chars.append(char)
            offset += 1
        return "".join(chars).casefold()

    for a, b in zip(left, right):
        if a == "*":
            results.append(True)
        elif b == "*":
            results.append(None)
        elif a == "-" or b == "-":
            results.append(a == b)
        else:
            actual_a, actual_b = literal(a), literal(b)
            results.append(
                None if actual_a is None or actual_b is None else actual_a == actual_b
            )
    return logic("AND", results)


def configuration(node, target, environment, comparator, depth=0, budget=None):
    if budget is None:
        budget = {"nodes": 0, "leaves": 0}
    budget["nodes"] += 1
    require(
        depth <= 12 and budget["nodes"] <= 256 and isinstance(node, dict),
        "Configuration node budget or shape",
    )
    leaves = node.get("cpeMatch", [])
    children = node.get("nodes", [])
    require(
        isinstance(leaves, list) and isinstance(children, list),
        "Configuration array shape",
    )
    values, targets = [], []
    for leaf in leaves:
        budget["leaves"] += 1
        require(
            budget["leaves"] <= 2048
            and isinstance(leaf, dict)
            and type(leaf.get("vulnerable")) is bool,
            "Invalid or excessive CPE leaf",
        )
        cpe_fields(leaf["criteria"])
        candidates = (
            [dict(cpe=target, comparator=comparator)]
            if leaf["vulnerable"]
            else environment["platforms"]
        )
        states = [
            leaf_match(leaf, candidate["cpe"], candidate["comparator"])
            for candidate in candidates
        ]
        if leaf["vulnerable"]:
            value = logic("OR", states)
        elif True in states:
            value = True
        elif not environment["complete"]:
            value = None
        else:
            value = logic("OR", states) if states else False
        values.append(value)
        targets.append(value if leaf["vulnerable"] else False)
    for child in children:
        matched, vulnerable = configuration(
            child, target, environment, comparator, depth + 1, budget
        )
        values.append(matched)
        targets.append(vulnerable)
    matched = logic(node.get("operator", "OR"), values)
    vulnerable = logic("OR", targets)
    require(type(node.get("negate", False)) is bool, "Invalid negation")
    if node.get("negate", False):
        matched = None if matched is None else not matched
        vulnerable = None
    return matched, logic("AND", [matched, vulnerable])


def nvd_status(
    advisory,
    target=None,
    environment=None,
    comparator=None,
    *,
    mapping=None,
    component_identity=None,
    scope=None,
):
    from .dependency_mapping import reviewed_target, scoped_environment

    if not isinstance(advisory, dict):
        return "unknown", ["malformed_nvd"]
    if (
        str(advisory.get("status", "")).casefold() == "rejected"
        or str(advisory.get("vulnStatus", "")).casefold() == "rejected"
    ):
        return "inactive_record", ["rejected"]
    try:
        require(
            component_identity is not None and scope is not None,
            "component_mapping_context_missing",
        )
        target, mode = reviewed_target(component_identity, scope, mapping, target)
        observed = scoped_environment(environment, scope)
        configs = advisory.get("configurations")
        require(
            advisory.get("configurations_retained") is True
            and isinstance(configs, list)
            and 0 < len(configs) <= 100,
            "complete_configuration_missing",
        )
        budget = {"nodes": 0, "leaves": 0}
        results = [
            configuration(n, target, observed, mode, budget=budget) for n in configs
        ]
        conditions = logic("OR", [condition for condition, _ in results])
        vulnerable = logic("OR", [value for _, value in results])
        if vulnerable is True:
            return "affected_range_match", ["configuration_and_bound_target_match"]
        if conditions is False and any(
            relevant_target(node, target) for node in configs
        ):
            return "evaluated_nonmatch", ["complete_relevant_configuration_nonmatch"]
        return "unknown", ["target_or_environment_unresolved"]
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        return "unknown", ["unsupported_or_invalid_nvd", str(error)[:160]]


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
        affected = record.get("affected", [])
        if not isinstance(affected, list):
            return []
        return [
            dict(
                package=entry.get("package"),
                ranges=entry.get("ranges", []),
                explicit_versions=entry.get("versions", []),
            )
            for entry in affected[:100]
            if isinstance(entry, dict)
        ]
    if source != "nvd" or not isinstance(environment, dict) or not target:
        return []
    traces = []
    for index, node in enumerate(
        record.get("configurations", [])[:100]
        if isinstance(record.get("configurations"), list)
        else []
    ):
        try:
            condition, vulnerable = configuration(node, target, environment, comparator)
            traces.append(
                dict(
                    configuration=index,
                    condition=condition,
                    vulnerable_target=vulnerable,
                )
            )
        except (ValueError, TypeError, KeyError, AttributeError):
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
    mapping=None,
    catalog_database_sha256=None,
    admitted_report_sha256=None,
    as_of=None,
):
    if as_of is not None:
        strict_timestamp(as_of)
    from .advisory_identity import group_results
    from .dependency_mapping import reviewed_target, scoped_environment

    require(
        isinstance(component, dict) and isinstance(scope, dict),
        "Invalid assessment input",
    )
    require(
        set(scope) == {"repository", "revision", "inventory_sha256", "component_ref"},
        "Invalid scope",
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
        and isinstance(snapshot, str)
        and re.fullmatch(r"[a-f0-9]{64}", snapshot),
        "Invalid snapshot or inventory digest",
    )
    require(
        component.get("source_ref") == scope["component_ref"],
        "Component scope mismatch",
    )
    require(
        isinstance(records, list)
        and len(records) <= 100
        and len(encoded(records).encode()) <= 4 * 1024**2,
        "Record budget",
    )
    require(
        catalog_database_sha256 is None
        or re.fullmatch(r"[a-f0-9]{64}", catalog_database_sha256),
        "Invalid physical digest",
    )
    require(
        admitted_report_sha256 is None
        or (
            isinstance(admitted_report_sha256, str)
            and re.fullmatch(r"[a-f0-9]{64}", admitted_report_sha256)
        ),
        "Invalid admitted report digest",
    )
    try:
        ident = identity(component)
    except (ValueError, TypeError, KeyError, AttributeError):
        ident = None
    output, distinct, seen = [], [], {}
    for row in records:
        require(
            isinstance(row, dict)
            and {"source", "id", "record"}
            <= set(row)
            <= {"source", "id", "record", "kind", "format", "provenance"},
            "Invalid attributed record shape",
        )
        require(
            isinstance(row["record"], dict)
            and isinstance(row["source"], str)
            and 0 < len(row["source"]) <= 256
            and isinstance(row["id"], str)
            and re.fullmatch(r"[A-Za-z0-9:_.-]{1,160}", row["id"]),
            "Invalid source identity",
        )
        require(row["record"].get("id") == row["id"], "Advisory identity mismatch")
        digest = hashlib.sha256(encoded(row["record"]).encode()).hexdigest()
        key = (row["source"], row["id"])
        if key in seen:
            require(seen[key] == encoded(row), "Conflicting duplicate source identity")
            continue
        seen[key] = encoded(row)
        format_name = row.get(
            "format",
            row["source"] if row["source"] in ("nvd", "osv") else "unsupported",
        )
        require(
            format_name in ("nvd", "osv", "unsupported"), "Unsupported record format"
        )
        if ident is None:
            status, reasons = "unknown", ["component_identity_unknown"]
        elif format_name == "osv":
            status, reasons = osv_status(ident, row["record"], as_of=as_of)
        elif format_name == "nvd":
            status, reasons = nvd_status(
                row["record"],
                target_cpe,
                environment,
                comparator,
                mapping=mapping,
                component_identity=ident,
                scope=scope,
            )
        else:
            status, reasons = "unknown", ["unsupported_source_projection"]
        trace_target, trace_environment, trace_mode = None, None, None
        if format_name == "nvd" and ident is not None:
            try:
                trace_target, trace_mode = reviewed_target(
                    ident, scope, mapping, target_cpe
                )
                trace_environment = scoped_environment(environment, scope)
            except (ValueError, TypeError, KeyError, AttributeError):
                pass
        output.append(
            dict(
                source=row["source"],
                kind=row.get("kind"),
                format=format_name,
                id=row["id"],
                record_sha256=digest,
                status=status,
                reason_codes=reasons,
                provenance=row.get("provenance"),
                trace=evaluation_trace(
                    format_name,
                    row["record"],
                    ident,
                    trace_target,
                    trace_environment,
                    trace_mode,
                ),
            )
        )
        distinct.append(row)
    groups, counts, aggregate = group_results(output, distinct)
    result = dict(
        schema="appsec.dependency-assessment.v2",
        scope=scope,
        catalog_snapshot=snapshot,
        catalog_database_sha256=catalog_database_sha256,
        admitted_report_sha256=admitted_report_sha256,
        source_assertions_not_independently_verified=True,
        policy=POLICY,
        as_of=as_of,
        comparators={
            name: library_version(name)
            for name in ("packaging", "semantic-version", "packageurl-python")
        },
        input_sha256=hashlib.sha256(
            encoded(
                dict(
                    as_of=as_of,
                    component=component,
                    records=records,
                    target_cpe=target_cpe,
                    environment=environment,
                    comparator=comparator,
                    mapping=mapping,
                )
            ).encode()
        ).hexdigest(),
        identity=ident,
        mapping=mapping,
        environment=environment,
        advisory_results=output,
        advisory_groups=groups,
        component_summary=counts,
        aggregate=aggregate,
        review_required=True,
        limitations=[
            "reviewed_mapping_is_local_input_attestation",
            "no_exploitability_or_fix_verdict",
            "maven_git_and_general_cpe_patterns_unsupported",
        ],
    )
    require(len(encoded(result).encode()) <= 4 * 1024**2, "Assessment output budget")
    return dict(
        sha256=hashlib.sha256(encoded(result).encode()).hexdigest(), assessment=result
    )


def verify(receipt, component, records, scope, snapshot, **context):
    if (
        not isinstance(receipt, dict)
        or not isinstance(receipt.get("assessment"), dict)
        or receipt["assessment"].get("schema") != "appsec.dependency-assessment.v2"
        or receipt["assessment"].get("policy") != POLICY
    ):
        return False
    return receipt == assess(component, records, scope, snapshot, **context)


def package_purl_agrees(value, component_identity):
    require(isinstance(value, str) and len(value) <= 2048, "Invalid advisory PURL")
    package = PackageURL.from_string(value)
    require(package.version is None, "OSV advisory PURL must not contain a version")
    require(not package.qualifiers and not package.subpath, "Unsupported advisory PURL")
    candidate = identity(
        dict(
            purl=(
                package.to_string()
                if package.version
                else package._replace(version=component_identity["version"]).to_string()
            ),
            version=component_identity["version"],
        )
    )
    return candidate["canonical_purl"] == component_identity["canonical_purl"]


def leaf_match(leaf, candidate, mode):
    value = cpe_match(leaf["criteria"], candidate)
    starts = [
        key for key in ("versionStartIncluding", "versionStartExcluding") if key in leaf
    ]
    ends = [
        key for key in ("versionEndIncluding", "versionEndExcluding") if key in leaf
    ]
    require(len(starts) <= 1 and len(ends) <= 1, "Conflicting version bounds")
    bounds = starts + ends
    if not bounds:
        return value
    if mode not in ("semver", "pep440") or cpe_fields(candidate)[3] in ("*", "-"):
        return False if value is False else None
    for key in bounds:
        require(
            isinstance(leaf[key], str) and len(leaf[key]) <= 256,
            "Invalid version bound",
        )
        compare(leaf[key], leaf[key], mode)
    if starts and ends:
        order = compare(leaf[starts[0]], leaf[ends[0]], mode)
        require(
            order < 0
            or (
                order == 0
                and starts[0].endswith("Including")
                and ends[0].endswith("Including")
            ),
            "Contradictory version bounds",
        )
    checks = [value]
    for key in bounds:
        order = compare(cpe_fields(candidate)[3], leaf[key], mode)
        checks.append(
            order >= 0
            if key == "versionStartIncluding"
            else (
                order > 0
                if key == "versionStartExcluding"
                else order <= 0 if key == "versionEndIncluding" else order < 0
            )
        )
    return logic("AND", checks)
