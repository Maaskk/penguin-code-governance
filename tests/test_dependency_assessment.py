import copy
import unittest
from app.dependency_assessment import (
    assess,
    verify,
    identity,
    compare,
    interval_match,
    logic,
    cpe_match,
    nvd_status as raw_nvd_status,
    osv_status,
)

CPE = "cpe:2.3:a:example:service:1.2.0:*:*:*:*:*:*:*"
SCOPE = dict(
    repository="authored/example",
    revision="a" * 40,
    inventory_sha256="b" * 64,
    component_ref="fixture:component",
)
COMPONENT = dict(
    purl="pkg:npm/example@1.2.0", version="1.2.0", source_ref="fixture:component"
)


def mapping_fixture(component=COMPONENT, target=CPE):
    return dict(
        status="reviewed",
        authority="authored-test-reviewer",
        evidence_ref="fixture:mapping",
        component_ref=component["source_ref"],
        repository=SCOPE["repository"],
        revision=SCOPE["revision"],
        purl=component["purl"],
        target_cpe=target,
        comparator="semver",
    )


def nvd_status(advisory, target, platforms, comparator=None):
    version = target.split(":")[5]
    component = dict(COMPONENT, version=version, purl="pkg:npm/example@" + version)
    evidence = dict(
        repository=SCOPE["repository"],
        revision=SCOPE["revision"],
        complete=False,
        evidence_ref="fixture:observed",
        platforms=[
            dict(cpe=cpe, comparator=None, evidence_ref="fixture:platform")
            for cpe in platforms
        ],
    )
    return raw_nvd_status(
        advisory,
        target,
        evidence,
        comparator,
        mapping=mapping_fixture(component, target),
        component_identity=identity(component),
        scope=SCOPE,
    )


class DependencyAssessmentTest(unittest.TestCase):
    def test_identity_ecosystems_and_scope(self):
        for purl, version, name in [
            ("pkg:pypi/Example_Lib@1.0", "1.0", "example-lib"),
            ("pkg:npm/%40example/lib@1.0.0", "1.0.0", "@example/lib"),
            ("pkg:maven/org.example/lib@1.0", "1.0", "org.example:lib"),
        ]:
            self.assertEqual(identity(dict(purl=purl, version=version))["name"], name)
        for component in [
            dict(purl="name-only", version="1"),
            dict(purl="pkg:npm/a@1.0.0", version="2.0.0"),
            dict(purl="pkg:npm/a@1.0.0?arch=x64", version="1.0.0"),
        ]:
            with self.assertRaises((ValueError, TypeError)):
                identity(component)

    def test_version_order(self):
        cases = [
            ("semver", "1.10.0", "1.2.0", 1),
            ("semver", "1.0.0-rc.1", "1.0.0", -1),
            ("semver", "1.0.0+a", "1.0.0+b", 0),
            ("pep440", "1!1.0", "2.0", 1),
            ("pep440", "1.0.post1", "1.0", 1),
            ("pep440", "1.0.dev1", "1.0", -1),
        ]
        for mode, a, b, want in cases:
            with self.subTest(mode=mode, a=a):
                self.assertEqual(compare(a, b, mode), want)
        with self.assertRaises(ValueError):
            compare("1", "2", "maven")

    def test_osv_boundaries_and_disjoint(self):
        for key, end_match in [
            ("fixed", False),
            ("last_affected", True),
            ("limit", False),
        ]:
            events = [dict(introduced="0"), {key: "2.0.0"}]
            self.assertEqual(interval_match(events, "2.0.0", "semver"), end_match)
        events = [
            dict(introduced="1.0.0"),
            dict(fixed="1.1.0"),
            dict(introduced="2.0.0"),
            dict(fixed="2.1.0"),
        ]
        self.assertFalse(interval_match(events, "1.5.0", "semver"))
        self.assertTrue(
            interval_match(
                [dict(introduced="1.0.0"), dict(last_affected="1.0.0")],
                "1.0.0",
                "semver",
            )
        )

    def test_malformed_events(self):
        for events in [
            [dict(fixed="1.0.0")],
            [dict(introduced="2.0.0"), dict(fixed="1.0.0")],
            [dict(introduced="0"), dict(introduced="1.0.0")],
            [],
            [dict(introduced="0", fixed="1.0.0")],
        ]:
            with self.subTest(events=events), self.assertRaises(ValueError):
                interval_match(events, "1.2.0", "semver")

    def test_osv_inactive_unknown_and_exact(self):
        ident = identity(COMPONENT)
        self.assertEqual(
            osv_status(
                ident,
                dict(withdrawn="2026-01-01T00:00:00Z"),
                as_of="2026-12-10T00:00:00Z",
            )[0],
            "inactive_record",
        )
        entry = dict(package=dict(ecosystem="npm", name="example"), versions=["1.2.0"])
        self.assertEqual(
            osv_status(ident, dict(affected=[entry]))[0], "affected_range_match"
        )
        entry["ranges"] = [dict(type="GIT", events=[dict(introduced="0")])]
        entry["versions"] = []
        self.assertEqual(osv_status(ident, dict(affected=[entry]))[0], "unknown")
        entry["package"]["ecosystem"] = "PyPI"
        self.assertEqual(osv_status(ident, dict(affected=[entry]))[0], "unknown")

    def test_three_valued_logic(self):
        for op, values, want in [
            ("AND", [True, None], None),
            ("AND", [False, None], False),
            ("OR", [True, None], True),
            ("OR", [False, None], None),
        ]:
            self.assertIs(logic(op, values), want)

    def test_cpe_binding(self):
        self.assertTrue(cpe_match(CPE, CPE))
        self.assertFalse(cpe_match(CPE, CPE.replace("service", "other")))
        self.assertTrue(cpe_match(CPE.replace("1.2.0", "*"), CPE))
        self.assertIsNone(cpe_match(CPE, CPE.replace("1.2.0", "*")))
        self.assertFalse(cpe_match(CPE.replace("1.2.0", "-"), CPE))
        escaped = CPE.replace("service", r"service\:special")
        self.assertTrue(cpe_match(escaped, escaped))
        self.assertIsNone(cpe_match(CPE.replace("service", "serv*"), CPE))

    def test_nvd_environment_and_context(self):
        leaf = dict(criteria=CPE, vulnerable=True)
        osleaf = dict(criteria="cpe:2.3:o:example:os:1:*:*:*:*:*:*:*", vulnerable=False)
        source = dict(
            configurations_retained=True,
            configurations=[dict(operator="AND", cpeMatch=[leaf, osleaf])],
        )
        self.assertEqual(nvd_status(source, CPE, [])[0], "unknown")
        self.assertEqual(
            nvd_status(source, CPE, [osleaf["criteria"]])[0], "affected_range_match"
        )
        source["configurations"] = [dict(operator="OR", cpeMatch=[osleaf])]
        self.assertEqual(nvd_status(source, CPE, [osleaf["criteria"]])[0], "unknown")
        source["configurations_retained"] = False
        self.assertEqual(nvd_status(source, CPE, [])[0], "unknown")

    def test_nvd_bounds_and_negation(self):
        leaf = dict(
            criteria=CPE.replace("1.2.0", "*"),
            vulnerable=True,
            versionStartIncluding="1.0.0",
            versionEndExcluding="2.0.0",
        )
        source = dict(
            configurations_retained=True,
            configurations=[dict(operator="OR", cpeMatch=[leaf])],
        )
        self.assertEqual(raw_nvd_status(source, CPE, [], None)[0], "unknown")
        self.assertEqual(
            nvd_status(source, CPE, [], "semver")[0], "affected_range_match"
        )
        self.assertEqual(
            nvd_status(source, CPE.replace("1.2.0", "2.0.0"), [], "semver")[0],
            "evaluated_nonmatch",
        )
        source["configurations"][0]["negate"] = True
        self.assertEqual(nvd_status(source, CPE, [], "semver")[0], "unknown")

    def test_deterministic_receipt_and_tamper(self):
        records = [
            dict(
                source="osv",
                id="x_FIXTURE-1",
                record=dict(
                    id="x_FIXTURE-1",
                    affected=[
                        dict(
                            package=dict(ecosystem="npm", name="example"),
                            ranges=[
                                dict(
                                    type="SEMVER",
                                    events=[dict(introduced="0"), dict(fixed="2.0.0")],
                                )
                            ],
                        )
                    ],
                ),
            )
        ]
        original = copy.deepcopy(COMPONENT)
        result = assess(COMPONENT, records, SCOPE, "c" * 64)
        self.assertEqual(result["assessment"]["aggregate"], "affected_range_match")
        self.assertTrue(verify(result, COMPONENT, records, SCOPE, "c" * 64))
        self.assertFalse(verify(result, COMPONENT, records, SCOPE, "d" * 64))
        bad = copy.deepcopy(result)
        bad["assessment"]["aggregate"] = "evaluated_nonmatch"
        self.assertFalse(verify(bad, COMPONENT, records, SCOPE, "c" * 64))
        self.assertEqual(COMPONENT, original)
        with self.assertRaises(ValueError):
            assess(dict(COMPONENT, source_ref="wrong"), records, SCOPE, "c" * 64)

    def test_distinct_advisories_preserve_positive_group(self):
        osv = dict(
            id="x_FIXTURE-1",
            affected=[
                dict(
                    package=dict(ecosystem="npm", name="example"),
                    ranges=[
                        dict(
                            type="SEMVER",
                            events=[dict(introduced="0"), dict(fixed="1.0.0")],
                        )
                    ],
                )
            ],
        )
        nvd = dict(
            id="CVE-2026-1000",
            configurations_retained=True,
            configurations=[
                dict(operator="OR", cpeMatch=[dict(criteria=CPE, vulnerable=True)])
            ],
        )
        records = [
            dict(source="osv", id=osv["id"], record=osv),
            dict(source="nvd", id=nvd["id"], record=nvd),
        ]
        self.assertEqual(
            assess(
                COMPONENT,
                records,
                SCOPE,
                "c" * 64,
                target_cpe=CPE,
                mapping=mapping_fixture(),
            )["assessment"]["aggregate"],
            "affected_range_match",
        )

    def test_configuration_does_not_combine_unrelated_branches(self):
        target = dict(criteria=CPE, vulnerable=True)
        context = dict(
            criteria="cpe:2.3:o:example:os:1:*:*:*:*:*:*:*", vulnerable=False
        )
        rejected_environment = dict(
            context, criteria=context["criteria"].replace(":1:", ":2:")
        )
        source = dict(
            configurations_retained=True,
            configurations=[
                dict(operator="OR", cpeMatch=[context]),
                dict(operator="AND", cpeMatch=[target, rejected_environment]),
            ],
        )
        self.assertNotEqual(
            nvd_status(source, CPE, [context["criteria"]])[0], "affected_range_match"
        )
