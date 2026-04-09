from __future__ import annotations

import unittest

from core.models import Component, Finding, Instance, Result
from reporting.json_report import (
    build_findings_summary,
    build_json_report,
    component_to_report_json,
    instance_to_report_json,
)


class JsonReportTests(unittest.TestCase):
    def test_instance_to_report_json_groups_components_by_classification(self) -> None:
        instance = Instance(
            cms_name="moodle",
            root_path="/bitnami/moodle",
            version="4.5.1",
            components=[
                Component(
                    type="mod",
                    name="forum",
                    version="2022112800",
                    path="/bitnami/moodle/mod/forum",
                    classification="core",
                    release="4.5.1",
                ),
                Component(
                    type="local",
                    name="customcert",
                    version="2024010100",
                    path="/bitnami/moodle/local/customcert",
                    classification="additional",
                ),
            ],
        )

        payload = instance_to_report_json(instance)

        self.assertNotIn("components", payload)
        self.assertEqual(payload["version"], "4.5.1")
        self.assertEqual(
            payload["components_by_classification"],
            {
                "core": [
                    {
                        "type": "mod",
                        "name": "forum",
                        "version": "2022112800",
                        "path": "/bitnami/moodle/mod/forum",
                        "requires": None,
                        "component": None,
                        "maturity": None,
                        "classification": "core",
                        "release": "4.5.1",
                    }
                ],
                "additional": [
                    {
                        "type": "local",
                        "name": "customcert",
                        "version": "2024010100",
                        "path": "/bitnami/moodle/local/customcert",
                        "requires": None,
                        "component": None,
                        "maturity": None,
                        "classification": "additional",
                    }
                ],
                "unknown": [],
            },
        )
        self.assertEqual(
            payload["components_summary"],
            {
                "count_total": 2,
                "count_core": 1,
                "count_additional": 1,
                "count_unknown": 0,
            },
        )

    def test_component_to_report_json_omits_release_when_missing(self) -> None:
        component = Component(
            type="local",
            name="customcert",
            version="2024010100",
            path="/bitnami/moodle/local/customcert",
            classification="additional",
        )

        payload = component_to_report_json(component)

        self.assertNotIn("release", payload)

    def test_build_findings_summary_returns_empty_shape(self) -> None:
        self.assertEqual(
            build_findings_summary([]),
            {
                "count_total": 0,
                "by_severity": {},
                "by_kind": {},
                "by_rule": {},
                "by_instance": {},
            },
        )

    def test_build_findings_summary_aggregates_regular_findings_only(self) -> None:
        findings = [
            Finding(
                id="MOODLE-SUSPICIOUS-ENV-FILE",
                kind="suspicious",
                message="Suspicious env file",
                severity="high",
                instance_root="/bitnami/moodle",
                metadata={"rule": "env"},
            ),
            Finding(
                id="MOODLE-SENSITIVE-WORLD-READABLE",
                kind="misconfig",
                message="World-readable sensitive file",
                severity="medium",
                instance_root="/bitnami/moodle",
                metadata={"rule": "world_readable"},
            ),
            Finding(
                id="MOODLE-SCAN-ERROR",
                kind="error",
                message="Analyzer error",
                severity="low",
                metadata=None,
            ),
            Finding(
                id="MOODLE-PERMISSIONS-SUMMARY",
                kind="misconfig",
                message="Permissions summary",
                severity="medium",
                instance_root="/bitnami/moodle",
                metadata={"count_total": 2},
            ),
            Finding(
                id="MOODLE-WEB-EXPOSURE-AGGREGATE",
                kind="web_exposure",
                message="Analyzer aggregate",
                severity="high",
                instance_root="/var/www/moodle2",
                metadata={"is_summary": True, "rule": "source_exposed"},
            ),
        ]

        self.assertEqual(
            build_findings_summary(findings),
            {
                "count_total": 3,
                "by_severity": {"high": 1, "medium": 1, "low": 1},
                "by_kind": {"suspicious": 1, "misconfig": 1, "error": 1},
                "by_rule": {"env": 1, "world_readable": 1, "MOODLE-SCAN-ERROR": 1},
                "by_instance": {"/bitnami/moodle": 2, "<unknown>": 1},
            },
        )

    def test_build_findings_summary_excludes_metadata_marked_summary_without_summary_id(self) -> None:
        findings = [
            Finding(
                id="MOODLE-SUSPICIOUS-ENV-FILE",
                kind="suspicious",
                message="Suspicious env file",
                severity="high",
                instance_root="/bitnami/moodle",
                metadata={"rule": "env"},
            ),
            Finding(
                id="MOODLE-WEB-EXPOSURE-AGGREGATE",
                kind="web_exposure",
                message="Analyzer aggregate",
                severity="high",
                instance_root="/var/www/moodle2",
                metadata={"is_summary": True, "rule": "source_exposed"},
            ),
        ]

        self.assertEqual(
            build_findings_summary(findings),
            {
                "count_total": 1,
                "by_severity": {"high": 1},
                "by_kind": {"suspicious": 1},
                "by_rule": {"env": 1},
                "by_instance": {"/bitnami/moodle": 1},
            },
        )

    def test_build_findings_summary_falls_back_to_id_when_rule_is_empty(self) -> None:
        findings = [
            Finding(
                id="MOODLE-WEB-EXPOSURE-SOURCE-EXPOSED",
                kind="web_exposure",
                message="Source exposed",
                severity="high",
                instance_root="/bitnami/moodle",
                metadata={"rule": ""},
            )
        ]

        self.assertEqual(
            build_findings_summary(findings),
            {
                "count_total": 1,
                "by_severity": {"high": 1},
                "by_kind": {"web_exposure": 1},
                "by_rule": {"MOODLE-WEB-EXPOSURE-SOURCE-EXPOSED": 1},
                "by_instance": {"/bitnami/moodle": 1},
            },
        )

    def test_build_findings_summary_aggregates_cve_rules_under_single_bucket(self) -> None:
        findings = [
            Finding(
                id="MOODLE-VULN-CVE-2025-62399",
                kind="vuln",
                message="core 4.4.5 is affected by CVE-2025-62399",
                severity="high",
                instance_root="/bitnami/moodle",
                metadata={"rule": "CVE-2025-62399"},
            ),
            Finding(
                id="MOODLE-VULN-CVE-2025-62400",
                kind="vuln",
                message="core 4.4.5 is affected by CVE-2025-62400",
                severity="medium",
                instance_root="/bitnami/moodle",
                metadata={"rule": "CVE-2025-62400"},
            ),
            Finding(
                id="MOODLE-SUSPICIOUS-ENV-FILE",
                kind="suspicious",
                message="Suspicious env file",
                severity="high",
                instance_root="/bitnami/moodle",
                metadata={"rule": "env"},
            ),
        ]

        self.assertEqual(
            build_findings_summary(findings),
            {
                "count_total": 3,
                "by_severity": {"high": 2, "medium": 1},
                "by_kind": {"vuln": 2, "suspicious": 1},
                "by_rule": {"CVE": 2, "env": 1},
                "by_instance": {"/bitnami/moodle": 3},
            },
        )

    def test_build_json_report_includes_findings_summary(self) -> None:
        findings = [
            Finding(
                id="MOODLE-SUSPICIOUS-LOG-FILE",
                kind="suspicious",
                message="Suspicious log file",
                severity="low",
                instance_root="/bitnami/moodle",
                metadata={"rule": "log"},
            ),
            Finding(
                id="MOODLE-SUSPICIOUS-FILES-SUMMARY",
                kind="suspicious",
                message="Suspicious files summary",
                severity="medium",
                instance_root="/bitnami/moodle",
                metadata={"count_total": 10},
            ),
        ]
        result = Result(
            status="ok",
            host="127.0.0.1",
            root="/bitnami/moodle",
            findings=findings,
        )

        report = build_json_report(result)

        self.assertEqual(len(report["findings"]), 2)
        self.assertEqual(
            report["findings_summary"],
            {
                "count_total": 1,
                "by_severity": {"low": 1},
                "by_kind": {"suspicious": 1},
                "by_rule": {"log": 1},
                "by_instance": {"/bitnami/moodle": 1},
            },
        )

    def test_build_json_report_aggregates_mixed_analyzer_findings_summary(self) -> None:
        findings = [
            Finding(
                id="MOODLE-SUSPICIOUS-ENV-FILE",
                kind="suspicious",
                message="Suspicious env file",
                severity="high",
                instance_root="/bitnami/moodle",
                metadata={"rule": "env", "file_kind": "env"},
            ),
            Finding(
                id="MOODLE-SENSITIVE-WORLD-READABLE",
                kind="misconfig",
                message="World-readable sensitive file",
                severity="medium",
                instance_root="/bitnami/moodle",
                metadata={"rule": "world_readable", "file_kind": "config"},
            ),
            Finding(
                id="MOODLE-WEB-EXPOSURE-ROOT-CONFIG-SOURCE",
                kind="web_exposure",
                message="Verified raw PHP source exposure of root config.php",
                severity="high",
                instance_root="/srv/moodle-copy",
                metadata={"rule": "root_config_source_exposed", "file_kind": "root_config_php"},
            ),
            Finding(
                id="MOODLE-SUSPICIOUS-FILES-SUMMARY",
                kind="suspicious",
                message="Suspicious files summary",
                severity="medium",
                instance_root="/bitnami/moodle",
                metadata={"is_summary": True, "count_total": 10},
            ),
            Finding(
                id="MOODLE-PERMISSIONS-SUMMARY",
                kind="misconfig",
                message="Permissions summary",
                severity="medium",
                instance_root="/bitnami/moodle",
                metadata={"is_summary": True, "count_total": 2},
            ),
            Finding(
                id="MOODLE-WEB-EXPOSURE-SUMMARY",
                kind="web_exposure",
                message="Web exposure summary",
                severity="high",
                instance_root="/srv/moodle-copy",
                metadata={"is_summary": True, "count_total": 1},
            ),
        ]
        result = Result(
            status="ok",
            host="127.0.0.1",
            root="/bitnami/moodle",
            findings=findings,
        )

        report = build_json_report(result)

        self.assertEqual(
            report["findings_summary"],
            {
                "count_total": 3,
                "by_severity": {"high": 2, "medium": 1},
                "by_kind": {"suspicious": 1, "misconfig": 1, "web_exposure": 1},
                "by_rule": {
                    "env": 1,
                    "world_readable": 1,
                    "root_config_source_exposed": 1,
                },
                "by_instance": {"/bitnami/moodle": 2, "/srv/moodle-copy": 1},
            },
        )

    def test_build_findings_summary_excludes_summary_ids_case_insensitively(self) -> None:
        findings = [
            Finding(
                id="MOODLE-SUSPICIOUS-LOG-FILE",
                kind="suspicious",
                message="Suspicious log file",
                severity="low",
                instance_root="/bitnami/moodle",
                metadata={"rule": "log"},
            ),
            Finding(
                id="moodle-permissions-summary",
                kind="misconfig",
                message="Permissions summary",
                severity="medium",
                instance_root="/bitnami/moodle",
                metadata={"count_total": 10},
            ),
        ]

        self.assertEqual(
            build_findings_summary(findings),
            {
                "count_total": 1,
                "by_severity": {"low": 1},
                "by_kind": {"suspicious": 1},
                "by_rule": {"log": 1},
                "by_instance": {"/bitnami/moodle": 1},
            },
        )


if __name__ == "__main__":
    unittest.main()
