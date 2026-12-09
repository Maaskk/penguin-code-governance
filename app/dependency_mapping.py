"""Explicit component-to-CPE and environment evidence for assessment v2."""

from .cpe_snapshot import cpe_fields
from .vulnerability_catalog import require


def reviewed_target(ident, scope, mapping, target=None):
    from .dependency_assessment import identity, compare

    require(isinstance(mapping, dict), "reviewed_mapping_missing")
    expected = {
        "status",
        "authority",
        "evidence_ref",
        "component_ref",
        "repository",
        "revision",
        "purl",
        "target_cpe",
        "comparator",
    }
    require(set(mapping) == expected, "mapping_shape")
    require(mapping["status"] == "reviewed", "mapping_not_reviewed")
    require(
        all(
            isinstance(mapping[k], str) and 0 < len(mapping[k]) <= 2048
            for k in expected
        ),
        "mapping_text",
    )
    require(
        mapping["repository"] == scope["repository"]
        and mapping["revision"] == scope["revision"]
        and mapping["component_ref"] == scope["component_ref"],
        "mapping_scope_mismatch",
    )
    mapped = identity(dict(purl=mapping["purl"], version=ident["version"]))
    require(
        mapped["canonical_purl"] == ident["canonical_purl"], "mapping_purl_mismatch"
    )
    fields = cpe_fields(mapping["target_cpe"])
    require(
        fields[0] == "a" and all(v not in ("*", "-") for v in fields[1:4]),
        "mapping_target_incomplete",
    )
    mode = {"npm": "semver", "PyPI": "pep440"}.get(ident["ecosystem"])
    require(
        mode is not None and mapping["comparator"] == mode,
        "mapping_comparator_unsupported",
    )
    require(compare(ident["version"], fields[3], mode) == 0, "mapping_version_mismatch")
    require(
        target is None or target == mapping["target_cpe"], "mapping_target_mismatch"
    )
    return mapping["target_cpe"], mode


def scoped_environment(value, scope):
    if value is None:
        return dict(complete=False, platforms=[], evidence_ref=None)
    require(
        isinstance(value, dict)
        and set(value)
        == {"repository", "revision", "complete", "evidence_ref", "platforms"},
        "environment_shape",
    )
    require(
        value["repository"] == scope["repository"]
        and value["revision"] == scope["revision"],
        "environment_scope_mismatch",
    )
    require(
        type(value["complete"]) is bool
        and isinstance(value["evidence_ref"], str)
        and 0 < len(value["evidence_ref"]) <= 2048,
        "environment_evidence",
    )
    require(
        isinstance(value["platforms"], list) and len(value["platforms"]) <= 100,
        "environment_platform_budget",
    )
    for platform in value["platforms"]:
        require(
            isinstance(platform, dict)
            and set(platform) == {"cpe", "comparator", "evidence_ref"},
            "environment_platform_shape",
        )
        cpe_fields(platform["cpe"])
        require(
            platform["comparator"] in (None, "semver", "pep440"),
            "environment_comparator_unsupported",
        )
        require(
            isinstance(platform["evidence_ref"], str)
            and 0 < len(platform["evidence_ref"]) <= 2048,
            "environment_platform_evidence",
        )
    return value
