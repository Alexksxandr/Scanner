from __future__ import annotations

import unittest

from core.vuln_contract import (
    AffectedVersionRange,
    ProductRef,
    VersionConstraint,
    VulnerabilityRecord,
    VulnerabilityTarget,
    core_product_ref,
)
from storage.vulns.matcher import (
    filter_records_for_target_product,
    match_target_against_record,
    match_target_against_records,
    record_matches_target_product,
)


def _component_target(version: str = "4.1.2") -> VulnerabilityTarget:
    return VulnerabilityTarget(
        product=ProductRef(
            cms_name="moodle",
            component_type="mod",
            component_name="forum",
        ),
        installed_version=version,
        instance_root="/srv/moodle",
    )


def _component_record(
    advisory_id: str,
    *ranges: AffectedVersionRange,
    component_name: str = "forum",
    component_type: str = "mod",
) -> VulnerabilityRecord:
    return VulnerabilityRecord(
        advisory_id=advisory_id,
        product=ProductRef(
            cms_name="moodle",
            component_type=component_type,
            component_name=component_name,
        ),
        affected_ranges=tuple(ranges),
        severity="high",
        source="manual-fixture",
    )


class VulnMatcherTests(unittest.TestCase):
    def test_record_matches_target_product_uses_shared_product_identity(self) -> None:
        target = _component_target()
        matching_record = _component_record(
            "CVE-2026-10001",
            AffectedVersionRange(
                constraints=(VersionConstraint(operator="<", version="4.1.3"),),
            ),
        )
        other_record = _component_record(
            "CVE-2026-10002",
            AffectedVersionRange(
                constraints=(VersionConstraint(operator="<", version="4.1.3"),),
            ),
            component_name="quiz",
        )

        self.assertTrue(record_matches_target_product(target, matching_record))
        self.assertFalse(record_matches_target_product(target, other_record))

    def test_filter_records_for_target_product_keeps_only_matching_records(self) -> None:
        target = _component_target()
        matching_record = _component_record(
            "CVE-2026-10003",
            AffectedVersionRange(
                constraints=(VersionConstraint(operator="<", version="4.1.3"),),
            ),
        )
        other_record = _component_record(
            "CVE-2026-10004",
            AffectedVersionRange(
                constraints=(VersionConstraint(operator="<", version="4.1.3"),),
            ),
            component_name="quiz",
        )

        filtered = filter_records_for_target_product(target, [matching_record, other_record])

        self.assertEqual(filtered, [matching_record])

    def test_match_target_against_record_returns_none_when_product_does_not_match(self) -> None:
        target = _component_target()
        record = _component_record(
            "CVE-2026-10005",
            AffectedVersionRange(
                constraints=(VersionConstraint(operator="<", version="4.1.3"),),
            ),
            component_name="quiz",
        )

        self.assertIsNone(match_target_against_record(target, record))

    def test_match_target_against_record_returns_none_when_version_does_not_match(self) -> None:
        target = _component_target(version="4.1.3")
        record = _component_record(
            "CVE-2026-10006",
            AffectedVersionRange(
                constraints=(
                    VersionConstraint(operator=">=", version="4.1.0"),
                    VersionConstraint(operator="<", version="4.1.3"),
                ),
            ),
        )

        self.assertIsNone(match_target_against_record(target, record))

    def test_match_target_against_record_returns_match_with_all_matching_ranges(self) -> None:
        target = _component_target(version="4.1.2")
        first = AffectedVersionRange(
            constraints=(
                VersionConstraint(operator=">=", version="4.1.0"),
                VersionConstraint(operator="<", version="4.1.3"),
            ),
        )
        second = AffectedVersionRange(
            constraints=(VersionConstraint(operator="!=", version="4.1.1"),),
        )
        third = AffectedVersionRange(
            constraints=(VersionConstraint(operator=">", version="4.1.2"),),
        )
        record = _component_record("CVE-2026-10007", first, second, third)

        match = match_target_against_record(target, record)

        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.target, target)
        self.assertEqual(match.record, record)
        self.assertEqual(match.matched_ranges, (first, second))

    def test_match_target_against_records_preserves_input_order(self) -> None:
        target = _component_target(version="4.1.2")
        skipped_product = _component_record(
            "CVE-2026-10008",
            AffectedVersionRange(
                constraints=(VersionConstraint(operator="<", version="4.1.3"),),
            ),
            component_name="quiz",
        )
        first_match = _component_record(
            "CVE-2026-10009",
            AffectedVersionRange(
                constraints=(VersionConstraint(operator="<", version="4.1.3"),),
            ),
        )
        skipped_version = _component_record(
            "CVE-2026-10010",
            AffectedVersionRange(
                constraints=(VersionConstraint(operator=">", version="4.1.2"),),
            ),
        )
        second_match = _component_record(
            "CVE-2026-10011",
            AffectedVersionRange(
                constraints=(VersionConstraint(operator="==", version="4.1.2"),),
            ),
        )

        matches = match_target_against_records(
            target,
            [skipped_product, first_match, skipped_version, second_match],
        )

        self.assertEqual([match.record.advisory_id for match in matches], ["CVE-2026-10009", "CVE-2026-10011"])

    def test_matcher_handles_core_products_without_special_cms_logic(self) -> None:
        target = VulnerabilityTarget(
            product=core_product_ref("wordpress"),
            installed_version="6.0",
            instance_root="/srv/wordpress",
        )
        matching_record = VulnerabilityRecord(
            advisory_id="CVE-2026-10012",
            product=core_product_ref("wordpress"),
            affected_ranges=(
                AffectedVersionRange(
                    constraints=(VersionConstraint(operator="<=", version="6.0"),),
                ),
            ),
            severity="high",
            source="nvd",
        )

        match = match_target_against_record(target, matching_record)

        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.record.advisory_id, "CVE-2026-10012")


if __name__ == "__main__":
    unittest.main()
