from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from analyzers.engines.file_permissions import FilePermissionsAnalyzer, _build_findings_for_file
from analyzers.engines.suspicious_files import SuspiciousFilesAnalyzer
from core.context import ScanContext
from core.models import Instance, Result
from reporting.json_report import build_json_report


def _build_context(root: Path, config: dict[str, object]) -> ScanContext:
    return ScanContext(host="127.0.0.1", root=root, config=config, config_path=root / "scanner.yml")


def _build_result(root: Path) -> Result:
    return Result(
        status="ok",
        host="127.0.0.1",
        root=str(root),
        cms_data={"moodle": [Instance(cms_name="moodle", root_path=str(root), components=[])]},
        findings=[],
    )


def _build_permissions_config() -> dict[str, object]:
    return {
        "analyzers": {
            "file_permissions": {
                "max_examples": 10,
                "cms": {"moodle": {"enabled": True}},
            }
        }
    }


def _build_combined_config() -> dict[str, object]:
    return {
        "analyzers": {
            "file_permissions": {
                "max_examples": 10,
                "cms": {"moodle": {"enabled": True}},
            },
            "suspicious_files": {
                "max_examples": 10,
                "max_top_file_kinds": 10,
                "max_top_directories": 10,
                "cms": {"moodle": {"enabled": True}},
            },
        }
    }


@contextmanager
def _patched_file_modes(mode_by_path: dict[Path, int]):
    real_stat = Path.stat
    normalized_modes = {str(path.resolve(strict=False)): mode for path, mode in mode_by_path.items()}

    def fake_stat(self: Path, *args, **kwargs):
        real = real_stat(self, *args, **kwargs)
        key = str(self.resolve(strict=False))
        if key not in normalized_modes:
            return real

        values = list(real)
        values[0] = normalized_modes[key]
        return os.stat_result(values)

    with patch("pathlib.Path.stat", new=fake_stat):
        yield


class FilePermissionsAnalyzerTests(TestCase):
    def test_build_findings_for_file_emits_world_readable_for_env(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            env_path = root / ".env"
            env_path.write_bytes(b"APP_KEY=secret\n")
            instance = Instance(cms_name="moodle", root_path=str(root), components=[])

            findings = _build_findings_for_file(
                prefix="MOODLE",
                instance_root=root,
                instance=instance,
                full_path=env_path,
                rel_path=".env",
                file_kind="env",
                world_readable_severity="high",
                mode=0o604,
            )

            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual(finding.id, "MOODLE-SENSITIVE-WORLD-READABLE")
            self.assertEqual(finding.severity, "high")
            self.assertEqual(finding.metadata["rule"], "world_readable")
            self.assertEqual(finding.metadata["file_kind"], "env")
            self.assertEqual(finding.metadata["mode_octal"], "604")

    def test_build_findings_for_file_emits_group_and_world_writable(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            config_path = root / "config.php"
            config_path.write_bytes(b"<?php\n$CFG = new stdClass();\n")
            instance = Instance(cms_name="moodle", root_path=str(root), components=[])

            findings = _build_findings_for_file(
                prefix="MOODLE",
                instance_root=root,
                instance=instance,
                full_path=config_path,
                rel_path="config.php",
                file_kind="config",
                world_readable_severity="medium",
                mode=0o622,
            )

            self.assertEqual(
                [item.id for item in findings],
                ["MOODLE-PERMISSIONS-WORLD-WRITABLE", "MOODLE-PERMISSIONS-GROUP-WRITABLE"],
            )
            self.assertEqual(
                [item.metadata["rule"] for item in findings],
                ["world_writable", "group_writable"],
            )
            self.assertEqual([item.severity for item in findings], ["high", "medium"])

    def test_file_permissions_analyzer_emits_summary_aggregation(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            env_path = root / ".env"
            env_path.write_bytes(b"APP_KEY=secret\n")
            config_path = root / "config.php"
            config_path.write_bytes(b"<?php\n$CFG = new stdClass();\n")

            ctx = _build_context(root, _build_permissions_config())
            result = _build_result(root)

            with _patched_file_modes({env_path: 0o604, config_path: 0o622}):
                findings = FilePermissionsAnalyzer().run(ctx, result)

            regular_findings = [item for item in findings if item.id != "MOODLE-PERMISSIONS-SUMMARY"]
            self.assertEqual(len(regular_findings), 3)

            summaries = [item for item in findings if item.id == "MOODLE-PERMISSIONS-SUMMARY"]
            self.assertEqual(len(summaries), 1)

            summary = summaries[0]
            self.assertEqual(summary.metadata["count_total"], 3)
            self.assertEqual(summary.metadata["by_rule"], {"world_readable": 1, "world_writable": 1, "group_writable": 1})
            self.assertEqual(summary.metadata["by_file_kind"], {"env": 1, "config": 2})
            self.assertEqual(summary.metadata["by_severity"], {"high": 2, "medium": 1})

    def test_build_json_report_aggregates_results_from_multiple_analyzers(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            env_path = root / ".env"
            env_path.write_bytes(b"APP_KEY=secret\n")
            backup_path = root / "config.php.bak"
            backup_path.write_bytes(b"<?php\n")

            ctx = _build_context(root, _build_combined_config())
            result = _build_result(root)

            suspicious_findings = SuspiciousFilesAnalyzer().run(ctx, result)
            with _patched_file_modes({env_path: 0o604}):
                permission_findings = FilePermissionsAnalyzer().run(ctx, result)

            combined_findings = suspicious_findings + permission_findings
            report = build_json_report(
                Result(
                    status="ok",
                    host="127.0.0.1",
                    root=str(root),
                    cms_data=result.cms_data,
                    findings=combined_findings,
                )
            )

            self.assertEqual(
                report["findings_summary"],
                {
                    "count_total": 3,
                    "by_severity": {"high": 3},
                    "by_kind": {"suspicious": 2, "misconfig": 1},
                    "by_rule": {"env": 1, "config_backup": 1, "world_readable": 1},
                    "by_instance": {str(root): 3},
                },
            )
