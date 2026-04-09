from __future__ import annotations

import unittest

from analyzers.common.vuln_targets import (
    vulnerability_target_from_component,
    vulnerability_target_from_instance,
)
from core.models import Component, Instance
from core.vuln_contract import (
    AffectedVersionRange,
    ProductRef,
    VersionConstraint,
    VulnerabilityMatch,
    VulnerabilityRecord,
    core_product_ref,
)
from core.vuln_findings import finding_from_vulnerability_match


class VulnFindingBuilderTests(unittest.TestCase):
    def test_finding_from_vulnerability_match_formats_core_product_message_as_core(self) -> None:
        target = vulnerability_target_from_instance(
            Instance(
                cms_name="wordpress",
                root_path="/srv/wordpress",
                version="6.0",
            )
        )
        assert target is not None

        affected_range = AffectedVersionRange(
            constraints=(VersionConstraint(operator="<", version="6.0.1"),)
        )
        match = VulnerabilityMatch(
            target=target,
            record=VulnerabilityRecord(
                advisory_id="CVE-2026-54321",
                product=core_product_ref("wordpress"),
                affected_ranges=(affected_range,),
                severity="high",
                source="nvd",
            ),
            matched_ranges=(affected_range,),
        )

        finding = finding_from_vulnerability_match(match)

        self.assertEqual(finding.message, "core 6.0 is affected by CVE-2026-54321")

    def test_finding_from_vulnerability_match_builds_vuln_finding_payload(self) -> None:
        product = ProductRef(cms_name="moodle", component_type="mod", component_name="forum")
        target = vulnerability_target_from_component(
            Instance(cms_name="moodle", root_path="/srv/moodle"),
            Component(
                type="mod",
                name="forum",
                version="4.1.2",
                path="/srv/moodle/mod/forum",
            ),
        )
        assert target is not None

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
            source="osv",
            aliases=("GHSA-xxxx-yyyy-zzzz",),
            references=("https://example.test/CVE-2026-12345",),
            metadata={"source": "unit-test"},
        )
        match = VulnerabilityMatch(
            target=target,
            record=record,
            matched_ranges=(affected_range,),
        )

        finding = finding_from_vulnerability_match(match)

        self.assertEqual(finding.id, "MOODLE-VULN-CVE-2026-12345")
        self.assertEqual(finding.kind, "vuln")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.instance_root, "/srv/moodle")
        self.assertEqual(finding.component_name, "forum")
        self.assertEqual(finding.metadata["rule"], "CVE-2026-12345")
        self.assertEqual(finding.metadata["component_type"], "mod")
        self.assertEqual(finding.metadata["instance_root"], "/srv/moodle")
        self.assertEqual(finding.metadata["installed_version"], "4.1.2")
        self.assertEqual(finding.metadata["advisory_source"], "osv")
        self.assertEqual(
            finding.metadata["matched_ranges"],
            [
                {
                    "constraints": [
                        {"operator": ">=", "version": "4.1.0"},
                        {"operator": "<", "version": "4.1.3"},
                    ]
                }
            ],
        )
        self.assertEqual(finding.evidence["summary"], "Forum plugin allows privilege escalation.")
        self.assertEqual(finding.evidence["references"], ["https://example.test/CVE-2026-12345"])


if __name__ == "__main__":
    unittest.main()
