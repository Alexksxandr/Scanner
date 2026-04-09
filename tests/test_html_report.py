from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from core.models import Component, Finding, Instance, Result
from reporting.html_report import build_html_report, html_report_path_for, render_html_report


class HtmlReportTests(TestCase):
    def test_render_html_report_contains_core_sections_and_values(self) -> None:
        result = Result(
            status="ok",
            host="localhost:8080",
            root="/srv",
            cms_data={
                "moodle": [
                    Instance(
                        cms_name="moodle",
                        root_path="/srv/moodle",
                        version="4.5.1",
                        components=[
                            Component(
                                type="mod",
                                name="forum",
                                version="2024010100",
                                path="/srv/moodle/mod/forum",
                                component="mod_forum",
                                classification="core",
                            )
                        ],
                    )
                ]
            },
            findings=[
                Finding(
                    id="MOODLE-SUSPICIOUS-ENV-FILE",
                    kind="suspicious",
                    message="Suspicious file found: .env",
                    severity="high",
                    instance_root="/srv/moodle",
                    metadata={
                        "rule": "env",
                        "relative_path": ".env",
                        "file_kind": "env",
                    },
                    evidence={"path": "/srv/moodle/.env"},
                ),
                Finding(
                    id="MOODLE-SUSPICIOUS-FILES-SUMMARY",
                    kind="suspicious",
                    message="Suspicious files summary for moodle",
                    severity="medium",
                    instance_root="/srv/moodle",
                    metadata={
                        "is_summary": True,
                        "count_total": 1,
                        "by_file_kind": {"env": 1},
                    },
                ),
            ],
        )

        html = render_html_report(result)

        self.assertIn("CMS Security Scan Report", html)
        self.assertIn("Executive summary", html)
        self.assertIn("CMS instances", html)
        self.assertIn("Summary findings", html)
        self.assertIn("Regular findings by severity", html)
        self.assertIn("localhost:8080", html)
        self.assertIn("/srv/moodle", html)
        self.assertIn("Suspicious file found: .env", html)
        self.assertIn("4.5.1", html)
        self.assertIn("High", html)

    def test_build_html_report_writes_utf8_file(self) -> None:
        result = Result(
            status="ok",
            host="127.0.0.1",
            root="/srv/moodle",
            cms_data={},
            findings=[
                Finding(
                    id="CORE-ANALYZER-FAILED",
                    kind="error",
                    message="Проверка завершилась с ошибкой analyzer",
                    severity="medium",
                    metadata={"analyzer": "demo"},
                )
            ],
        )

        with TemporaryDirectory() as tmp_dir:
            output_path = Path(tmp_dir) / "scan_result.html"
            written_path = build_html_report(result, output_path)

            self.assertEqual(written_path, output_path)
            self.assertTrue(output_path.exists())
            content = output_path.read_text(encoding="utf-8")
            self.assertIn("Проверка завершилась с ошибкой analyzer", content)

    def test_render_html_report_handles_empty_findings(self) -> None:
        result = Result(
            status="ok",
            host="127.0.0.1",
            root="/srv/moodle",
            cms_data={
                "moodle": [Instance(cms_name="moodle", root_path="/srv/moodle", version="4.5.1", components=[])]
            },
            findings=[],
        )

        html = render_html_report(result)

        self.assertIn("No regular findings were reported.", html)
        self.assertIn("No summary findings were produced.", html)

    def test_render_html_report_handles_missing_metadata_and_evidence(self) -> None:
        result = Result(
            status="ok",
            host="127.0.0.1",
            root="/srv/moodle",
            cms_data={},
            findings=[
                Finding(
                    id="CORE-ANALYZER-FAILED",
                    kind="error",
                    message="Analyzer failed",
                    severity="low",
                    metadata=None,
                    evidence=None,
                )
            ],
        )

        html = render_html_report(result)

        self.assertIn("Analyzer failed", html)
        self.assertIn("No concise fields available.", html)

    def test_render_html_report_handles_multiple_instances(self) -> None:
        result = Result(
            status="ok",
            host="127.0.0.1",
            root="/srv",
            cms_data={
                "moodle": [
                    Instance(cms_name="moodle", root_path="/srv/moodle-a", version="4.1.9", components=[]),
                    Instance(cms_name="moodle", root_path="/srv/moodle-b", version="4.5.1", components=[]),
                ]
            },
            findings=[
                Finding(
                    id="MOODLE-SENSITIVE-WORLD-READABLE",
                    kind="misconfig",
                    message="Sensitive file is world-readable: config.php",
                    severity="medium",
                    instance_root="/srv/moodle-b",
                    metadata={"mode_octal": "644"},
                )
            ],
        )

        html = render_html_report(result)

        self.assertIn("/srv/moodle-a", html)
        self.assertIn("/srv/moodle-b", html)
        self.assertIn("Sensitive file is world-readable: config.php", html)

    def test_html_report_path_for_swaps_json_suffix(self) -> None:
        self.assertEqual(
            html_report_path_for(Path("runtime/reports/scan_result.json")),
            Path("runtime/reports/scan_result.html"),
        )


if __name__ == "__main__":
    import unittest

    unittest.main()
