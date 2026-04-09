from __future__ import annotations

import unittest

from core.vuln_contract import AffectedVersionRange, VersionConstraint
from storage.versions.compare import (
    compare_versions,
    version_matches_constraint,
    version_matches_range,
)
from storage.versions.normalize import NormalizedVersion, normalize_version


class VersionNormalizationTests(unittest.TestCase):
    def test_normalize_version_keeps_simple_semver_like_value(self) -> None:
        version = normalize_version("4.1")

        self.assertEqual(version.canonical, "4.1")
        self.assertEqual(version.parts, (4, 1))

    def test_normalize_version_removes_plus_suffix(self) -> None:
        version = normalize_version("4.1.9+")

        self.assertEqual(version.canonical, "4.1.9")
        self.assertEqual(version.parts, (4, 1, 9))

    def test_normalize_version_removes_build_metadata_suffix(self) -> None:
        version = normalize_version("4.1.9 (Build: 20240212)")

        self.assertEqual(version.canonical, "4.1.9")
        self.assertEqual(version.parts, (4, 1, 9))

    def test_normalize_version_trims_trailing_zero_parts(self) -> None:
        version = normalize_version("4.1.0")

        self.assertEqual(version.canonical, "4.1")
        self.assertEqual(version.parts, (4, 1))

    def test_normalize_version_raises_for_empty_value(self) -> None:
        with self.assertRaises(ValueError):
            normalize_version("   ")


class VersionComparisonTests(unittest.TestCase):
    def test_compare_versions_treats_trailing_zero_as_equal(self) -> None:
        self.assertEqual(compare_versions("4.1", "4.1.0"), 0)

    def test_compare_versions_detects_greater_version(self) -> None:
        self.assertEqual(compare_versions("4.1.9", "4.1"), 1)

    def test_compare_versions_detects_lower_version(self) -> None:
        self.assertEqual(compare_versions("4.1", "4.1.9"), -1)

    def test_compare_versions_accepts_normalized_version_instances(self) -> None:
        left = normalize_version("2024021200")
        right = NormalizedVersion(raw="2024021100", parts=(2024021100,))

        self.assertEqual(compare_versions(left, right), 1)


class VersionConstraintMatchingTests(unittest.TestCase):
    def test_version_matches_constraint_with_normalized_suffix_value(self) -> None:
        self.assertTrue(
            version_matches_constraint(
                "4.1.9+",
                VersionConstraint(operator="==", version="4.1.9"),
            )
        )

    def test_version_matches_range_when_all_constraints_match(self) -> None:
        affected_range = AffectedVersionRange(
            constraints=(
                VersionConstraint(operator=">=", version="4.1.0"),
                VersionConstraint(operator="<", version="4.1.3"),
            )
        )

        self.assertTrue(version_matches_range("4.1.2", affected_range))

    def test_version_does_not_match_range_when_upper_bound_fails(self) -> None:
        affected_range = AffectedVersionRange(
            constraints=(
                VersionConstraint(operator=">=", version="4.1.0"),
                VersionConstraint(operator="<", version="4.1.3"),
            )
        )

        self.assertFalse(version_matches_range("4.1.3", affected_range))

    def test_version_matches_range_with_build_metadata_suffix(self) -> None:
        affected_range = AffectedVersionRange(
            constraints=(
                VersionConstraint(operator=">=", version="4.1.9"),
                VersionConstraint(operator="<=", version="4.2.0"),
            )
        )

        self.assertTrue(version_matches_range("4.1.9 (Build: 20240212)", affected_range))


if __name__ == "__main__":
    unittest.main()
