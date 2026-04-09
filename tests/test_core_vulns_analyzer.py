from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from analyzers.cms.moodle.core_vulns import CoreVulnerabilitiesAnalyzer, DEFAULT_SOURCE_NAME
from core.context import ScanContext
from core.models import Instance, Result


def _build_context(
    root: Path,
    config: dict[str, object] | None = None,
    *,
    config_path: Path | None = None,
) -> ScanContext:
    return ScanContext(
        host="127.0.0.1",
        root=root,
        config=config or {},
        config_path=config_path or (root / "scanner.yml"),
    )


def _build_result(instances: list[Instance] | None = None, *, include_moodle: bool = True) -> Result:
    cms_data = {"moodle": instances or []} if include_moodle else {}
    return Result(
        status="ok",
        host="127.0.0.1",
        root="/scan-root",
        cms_data=cms_data,
        findings=[],
    )


class CoreVulnerabilitiesAnalyzerTests(TestCase):
    def test_returns_empty_when_moodle_instances_are_absent(self) -> None:
        analyzer = CoreVulnerabilitiesAnalyzer()
        ctx = _build_context(Path.cwd())
        result = _build_result(include_moodle=False)

        with patch("analyzers.cms.moodle.core_vulns.load_core_records") as load_records:
            findings = analyzer.run(ctx, result)

        self.assertEqual(findings, [])
        load_records.assert_not_called()

    def test_uses_configured_db_path_and_source_and_loads_records_once(self) -> None:
        analyzer = CoreVulnerabilitiesAnalyzer()

        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            advisory_db_path = root / "custom_moodle_vulns.json"
            ctx = _build_context(
                root,
                {
                    "analyzers": {
                        "core_vulns": {
                            "advisory_db_path": str(advisory_db_path),
                            "source_name": "custom-source",
                        }
                    }
                },
            )
            result = _build_result(
                [
                    Instance(cms_name="moodle", root_path="/srv/moodle-1", version="4.4.5"),
                    Instance(cms_name="moodle", root_path="/srv/moodle-2", version="4.4.6"),
                ]
            )

            with patch("analyzers.cms.moodle.core_vulns.load_core_records", return_value=[]) as load_records:
                findings = analyzer.run(ctx, result)

        self.assertEqual(findings, [])
        load_records.assert_called_once_with(advisory_db_path.resolve(), source="custom-source")

    def test_resolves_relative_db_path_from_project_root_when_config_lives_in_config_dir(self) -> None:
        analyzer = CoreVulnerabilitiesAnalyzer()

        with TemporaryDirectory() as tmp_dir:
            project_root = Path(tmp_dir).resolve()
            config_dir = project_root / "config"
            config_dir.mkdir()
            advisory_db_path = project_root / "storage" / "vulns" / "data" / "moodle" / "moodle_vulns.json"
            advisory_db_path.parent.mkdir(parents=True)
            advisory_db_path.write_text("{}", encoding="utf-8")

            ctx = _build_context(
                project_root,
                {
                    "analyzers": {
                        "core_vulns": {
                            "advisory_db_path": "storage/vulns/data/moodle/moodle_vulns.json",
                        }
                    }
                },
                config_path=config_dir / "scanner.yml",
            )
            result = _build_result([Instance(cms_name="moodle", root_path="/srv/moodle", version="4.4.5")])

            with patch("analyzers.cms.moodle.core_vulns.load_core_records", return_value=[]) as load_records:
                analyzer.run(ctx, result)

        self.assertEqual(load_records.call_args.args[0], advisory_db_path.resolve())
        self.assertEqual(load_records.call_args.kwargs["source"], DEFAULT_SOURCE_NAME)

    def test_skips_instances_without_version(self) -> None:
        analyzer = CoreVulnerabilitiesAnalyzer()
        ctx = _build_context(Path.cwd())
        result = _build_result(
            [
                Instance(cms_name="moodle", root_path="/srv/moodle-missing", version=None),
                Instance(cms_name="moodle", root_path="/srv/moodle-valid", version="4.4.5"),
            ]
        )

        with patch("analyzers.cms.moodle.core_vulns.load_core_records", return_value=[]) as load_records:
            with patch("analyzers.cms.moodle.core_vulns.match_target_against_records", return_value=[]) as matcher:
                findings = analyzer.run(ctx, result)

        self.assertEqual(findings, [])
        load_records.assert_called_once()
        matcher.assert_called_once()

    def test_uses_default_source_name_when_not_configured(self) -> None:
        analyzer = CoreVulnerabilitiesAnalyzer()
        ctx = _build_context(Path.cwd(), {"analyzers": {"core_vulns": {}}})
        result = _build_result([Instance(cms_name="moodle", root_path="/srv/moodle", version="4.4.5")])

        with patch("analyzers.cms.moodle.core_vulns.load_core_records", return_value=[]) as load_records:
            analyzer.run(ctx, result)

        self.assertEqual(load_records.call_args.kwargs["source"], DEFAULT_SOURCE_NAME)

    def test_builds_vuln_findings_for_matching_core_records(self) -> None:
        analyzer = CoreVulnerabilitiesAnalyzer()

        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            advisory_db_path = root / "moodle_vulns.json"
            advisory_db_path.write_text(
                json.dumps(
                    {
                        "source": "fixture",
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2025-62399",
                                    "descriptions": [
                                        {"lang": "en", "value": "Example description"},
                                    ],
                                    "metrics": {
                                        "cvssMetricV31": [
                                            {
                                                "cvssData": {
                                                    "baseScore": 7.5,
                                                    "baseSeverity": "HIGH",
                                                }
                                            }
                                        ]
                                    },
                                    "configurations": [
                                        {
                                            "nodes": [
                                                {
                                                    "cpeMatch": [
                                                        {
                                                            "vulnerable": True,
                                                            "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                                                            "versionStartIncluding": "4.4.0",
                                                            "versionEndIncluding": "4.4.11",
                                                        }
                                                    ]
                                                }
                                            ]
                                        }
                                    ],
                                    "references": [
                                        {"url": "https://example.test/CVE-2025-62399"},
                                    ],
                                }
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            ctx = _build_context(
                root,
                {
                    "analyzers": {
                        "core_vulns": {
                            "advisory_db_path": str(advisory_db_path),
                            "source_name": "manual-fixture",
                        }
                    }
                },
            )
            result = _build_result(
                [
                    Instance(cms_name="moodle", root_path="/srv/moodle-match", version="4.4.5"),
                    Instance(cms_name="moodle", root_path="/srv/moodle-no-match", version="4.5.0"),
                ]
            )

            findings = analyzer.run(ctx, result)

        self.assertEqual(len(findings), 2)
        regular_findings = [item for item in findings if item.id == "MOODLE-VULN-CVE-2025-62399"]
        summaries = [item for item in findings if item.id == "MOODLE-CORE-VULNS-SUMMARY"]
        self.assertEqual(len(regular_findings), 1)
        self.assertEqual(len(summaries), 1)

        finding = regular_findings[0]
        self.assertEqual(finding.kind, "vuln")
        self.assertEqual(finding.id, "MOODLE-VULN-CVE-2025-62399")
        self.assertEqual(finding.instance_root, "/srv/moodle-match")
        self.assertEqual(finding.component_name, "core")
        self.assertEqual(finding.message, "core 4.4.5 is affected by CVE-2025-62399: Example description")
        self.assertEqual(finding.metadata["component_type"], "core")
        self.assertEqual(finding.metadata["advisory_source"], "manual-fixture")
        self.assertEqual(finding.evidence["references"], ["https://example.test/CVE-2025-62399"])

    def test_emits_core_vulns_summary_with_expected_metadata(self) -> None:
        analyzer = CoreVulnerabilitiesAnalyzer()

        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            advisory_db_path = root / "moodle_vulns.json"
            advisory_db_path.write_text(
                json.dumps(
                    {
                        "source": "fixture",
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2025-62399",
                                    "descriptions": [
                                        {"lang": "en", "value": "Example high severity vuln"},
                                    ],
                                    "metrics": {
                                        "cvssMetricV31": [
                                            {
                                                "cvssData": {
                                                    "baseScore": 7.5,
                                                    "baseSeverity": "HIGH",
                                                }
                                            }
                                        ]
                                    },
                                    "configurations": [
                                        {
                                            "nodes": [
                                                {
                                                    "cpeMatch": [
                                                        {
                                                            "vulnerable": True,
                                                            "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                                                            "versionStartIncluding": "4.4.0",
                                                            "versionEndIncluding": "4.4.11",
                                                        }
                                                    ]
                                                }
                                            ]
                                        }
                                    ],
                                }
                            },
                            {
                                "cve": {
                                    "id": "CVE-2025-62400",
                                    "descriptions": [
                                        {"lang": "en", "value": "Example low severity vuln"},
                                    ],
                                    "metrics": {
                                        "cvssMetricV31": [
                                            {
                                                "cvssData": {
                                                    "baseScore": 3.1,
                                                    "baseSeverity": "LOW",
                                                }
                                            }
                                        ]
                                    },
                                    "configurations": [
                                        {
                                            "nodes": [
                                                {
                                                    "cpeMatch": [
                                                        {
                                                            "vulnerable": True,
                                                            "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                                                            "versionStartIncluding": "4.4.0",
                                                            "versionEndIncluding": "4.4.11",
                                                        }
                                                    ]
                                                }
                                            ]
                                        }
                                    ],
                                }
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            ctx = _build_context(
                root,
                {
                    "analyzers": {
                        "core_vulns": {
                            "advisory_db_path": str(advisory_db_path),
                            "source_name": "manual-fixture",
                        }
                    }
                },
            )
            result = _build_result([Instance(cms_name="moodle", root_path="/srv/moodle-match", version="4.4.5")])

            findings = analyzer.run(ctx, result)

        summaries = [item for item in findings if item.id == "MOODLE-CORE-VULNS-SUMMARY"]
        self.assertEqual(len(summaries), 1)

        summary = summaries[0]
        self.assertEqual(summary.kind, "vuln")
        self.assertEqual(summary.severity, "high")
        self.assertEqual(summary.instance_root, "/srv/moodle-match")
        self.assertEqual(summary.component_name, "core")
        self.assertEqual(
            summary.message,
            "Moodle core vulnerability summary: 2 matches found for installed version 4.4.5",
        )
        self.assertEqual(
            summary.metadata,
            {
                "installed_version": "4.4.5",
                "count_total": 2,
                "count_unique_cves": 2,
                "by_severity": {"high": 1, "low": 1},
                "advisory_source": "manual-fixture",
            },
        )
        self.assertEqual(summary.evidence, {})


if __name__ == "__main__":
    import unittest

    unittest.main()
