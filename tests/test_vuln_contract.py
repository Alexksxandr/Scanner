from __future__ import annotations

import unittest

from core.vuln_contract import (
    AffectedVersionRange,
    CORE_COMPONENT_NAME,
    CORE_COMPONENT_TYPE,
    ProductRef,
    VersionConstraint,
    VulnerabilityRecord,
    core_product_ref,
    product_matches,
)


class VulnContractTests(unittest.TestCase):
    def test_product_matches_compares_normalized_identity(self) -> None:
        left = ProductRef(cms_name=" Moodle ", component_type=" MOD ", component_name=" Forum ")
        right = ProductRef(cms_name="moodle", component_type="mod", component_name="forum")

        self.assertTrue(product_matches(left, right))

    def test_core_product_ref_uses_canonical_core_representation(self) -> None:
        product = core_product_ref("wordpress")

        self.assertEqual(product.cms_name, "wordpress")
        self.assertEqual(product.component_type, CORE_COMPONENT_TYPE)
        self.assertEqual(product.component_name, CORE_COMPONENT_NAME)

    def test_core_product_ref_matches_explicit_core_core_shape(self) -> None:
        canonical = core_product_ref("moodle")
        explicit = ProductRef(
            cms_name="moodle",
            component_type="core",
            component_name="core",
        )
        non_canonical = ProductRef(
            cms_name="moodle",
            component_type="core",
            component_name="moodle",
        )

        self.assertTrue(product_matches(canonical, explicit))
        self.assertFalse(product_matches(canonical, non_canonical))

    def test_product_ref_exposes_product_level_aliases(self) -> None:
        product = ProductRef(
            cms_name="moodle",
            component_type="mod",
            component_name="forum",
        )

        self.assertEqual(product.product_type, "mod")
        self.assertEqual(product.product_name, "forum")

    def test_vulnerability_record_normalizes_severity_to_project_canon(self) -> None:
        record = VulnerabilityRecord(
            advisory_id="CVE-2026-77777",
            product=core_product_ref("moodle"),
            affected_ranges=(
                AffectedVersionRange(
                    constraints=(VersionConstraint(operator="<", version="4.5.2"),),
                ),
            ),
            severity="IMPORTANT",
            source="vendor-advisory",
        )

        self.assertEqual(record.severity, "high")
        self.assertEqual(record.source, "vendor-advisory")
        self.assertEqual(record.metadata["severity_raw"], "IMPORTANT")

    def test_vulnerability_record_unknown_severity_falls_back_to_medium(self) -> None:
        record = VulnerabilityRecord(
            advisory_id="CVE-2026-88888",
            product=core_product_ref("wordpress"),
            affected_ranges=(
                AffectedVersionRange(
                    constraints=(VersionConstraint(operator="<=", version="6.8.1"),),
                ),
            ),
            severity="UNRATED",
        )

        self.assertEqual(record.severity, "medium")
        self.assertEqual(record.source, "unknown")
        self.assertEqual(record.metadata["severity_raw"], "UNRATED")
        self.assertIs(record.metadata["severity_invalid"], True)

    def test_vulnerability_record_empty_severity_is_marked_invalid(self) -> None:
        record = VulnerabilityRecord(
            advisory_id="CVE-2026-99999",
            product=core_product_ref("wordpress"),
            affected_ranges=(
                AffectedVersionRange(
                    constraints=(VersionConstraint(operator="<", version="6.9.0"),),
                ),
            ),
            severity="   ",
        )

        self.assertEqual(record.severity, "medium")
        self.assertEqual(record.metadata["severity_raw"], "   ")
        self.assertIs(record.metadata["severity_invalid"], True)

    def test_affected_version_range_requires_non_empty_constraints(self) -> None:
        with self.assertRaises(ValueError):
            AffectedVersionRange(constraints=())

    def test_version_constraint_rejects_unknown_operator(self) -> None:
        with self.assertRaises(ValueError):
            VersionConstraint(operator="~=", version="4.1.0")  # type: ignore[arg-type]

    def test_vulnerability_record_serializes_normalized_ranges(self) -> None:
        product = ProductRef(cms_name="moodle", component_type="mod", component_name="forum")
        affected_range = AffectedVersionRange(
            constraints=(
                VersionConstraint(operator=">=", version="4.1.0"),
                VersionConstraint(operator="<", version="4.1.3"),
            )
        )
        record = VulnerabilityRecord(
            advisory_id="CVE-2026-12345",
            product=product,
            affected_ranges=(affected_range,),
            summary="Forum plugin allows privilege escalation.",
            severity="high",
            source="manual-fixture",
            aliases=("GHSA-xxxx-yyyy-zzzz",),
            references=("https://example.test/CVE-2026-12345",),
            metadata={"source": "unit-test"},
        )

        self.assertEqual(
            record.to_json(),
            {
                "advisory_id": "CVE-2026-12345",
                "product": {
                    "cms_name": "moodle",
                    "component_name": "forum",
                    "component_type": "mod",
                },
                "affected_ranges": [
                    {
                        "constraints": [
                            {"operator": ">=", "version": "4.1.0"},
                            {"operator": "<", "version": "4.1.3"},
                        ]
                    }
                ],
                "summary": "Forum plugin allows privilege escalation.",
                "severity": "high",
                "source": "manual-fixture",
                "aliases": ["GHSA-xxxx-yyyy-zzzz"],
                "references": ["https://example.test/CVE-2026-12345"],
                "metadata": {"source": "unit-test"},
            },
        )


if __name__ == "__main__":
    unittest.main()
