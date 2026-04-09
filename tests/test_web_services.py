from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from web.services.result_loader import ResultLoader
from web.services.result_store import FileScanResultStore
from web.services.scan_runner import SubprocessScanRunner


class WebServicesTests(TestCase):
    def test_result_store_creates_updates_and_lists_scan_records(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                host="127.0.0.1:8080",
                root="/srv/moodle",
                config_path="/etc/scanner.yml",
                label="Primary",
            )

            self.assertEqual(record.status, "pending")
            self.assertTrue(store.meta_path(record.scan_id).exists())
            self.assertTrue(Path(record.stdout_log_path or "").exists())
            self.assertTrue(Path(record.stderr_log_path or "").exists())

            updated = store.update_scan(record.scan_id, status="running", started_at="2026-04-09T18:00:00+00:00")
            self.assertEqual(updated.status, "running")
            self.assertEqual(store.get_scan(record.scan_id).status, "running")
            self.assertEqual(len(store.list_scans()), 1)

    def test_result_loader_reads_summary_from_json_report(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                host="localhost:8080",
                root="/srv/moodle",
                config_path="/etc/scanner.yml",
            )
            Path(record.json_report_path or "").write_text(
                json.dumps(
                    {
                        "status": "ok",
                        "cms_data": {
                            "moodle": [
                                {
                                    "cms_name": "moodle",
                                    "root_path": "/srv/moodle",
                                    "version": "4.5.1",
                                    "components_summary": {
                                        "count_total": 12,
                                        "count_core": 10,
                                        "count_additional": 2,
                                        "count_unknown": 0,
                                    },
                                }
                            ]
                        },
                        "findings": [
                            {
                                "id": "MOODLE-SUSPICIOUS-ENV-FILE",
                                "kind": "suspicious",
                                "message": "Suspicious env file",
                                "severity": "high",
                                "instance_root": "/srv/moodle",
                                "metadata": {"rule": "env"},
                            },
                            {
                                "id": "MOODLE-SUSPICIOUS-FILES-SUMMARY",
                                "kind": "suspicious",
                                "message": "Suspicious summary",
                                "severity": "medium",
                                "metadata": {"is_summary": True, "count_total": 1},
                            },
                        ],
                        "findings_summary": {
                            "count_total": 1,
                            "by_severity": {"high": 1},
                            "by_kind": {"suspicious": 1},
                            "by_rule": {"env": 1},
                        },
                    }
                ),
                encoding="utf-8",
            )

            summary = ResultLoader().load_summary(record)

            self.assertTrue(summary.available)
            self.assertEqual(summary.findings_total, 1)
            self.assertEqual(summary.all_findings_total, 2)
            self.assertEqual(summary.summary_findings_count, 1)
            self.assertEqual(summary.instances_count, 1)
            self.assertEqual(summary.severity_counts["high"], 1)
            self.assertEqual(summary.kind_counts["suspicious"], 1)
            self.assertEqual(summary.instances[0]["component_count"], 12)
            self.assertEqual(summary.top_rules[0], {"key": "env", "count": 1})

    def test_result_loader_handles_broken_json_and_missing_report(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                host="localhost",
                root="/srv/moodle",
                config_path="/etc/scanner.yml",
            )

            missing_summary = ResultLoader().load_summary(record)
            self.assertFalse(missing_summary.available)

            Path(record.json_report_path or "").write_text("{bad json", encoding="utf-8")
            broken_summary = ResultLoader().load_summary(record)
            self.assertFalse(broken_summary.available)
            self.assertIn("corrupted", broken_summary.error or "")

    def test_subprocess_scan_runner_marks_successful_run_completed(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            record = store.create_scan(
                host="localhost:8080",
                root="/srv/moodle",
                config_path=str(base_dir / "scanner.yml"),
            )
            runner = SubprocessScanRunner(store=store, project_root="e:/scanner", async_mode=False)

            def fake_run(command, cwd, stdout, stderr, text, encoding):
                self.assertIn("--config", command)
                output_path = Path(command[command.index("--output") + 1])
                output_path.write_text(
                    json.dumps({"status": "ok", "cms_data": {}, "findings": [], "findings_summary": {"count_total": 0}}),
                    encoding="utf-8",
                )
                output_path.with_suffix(".html").write_text("<html><body>report</body></html>", encoding="utf-8")
                stdout.write("scan completed")
                return SimpleNamespace(returncode=0)

            with patch("web.services.scan_runner.subprocess.run", side_effect=fake_run):
                updated = runner.start_scan(record)

            self.assertEqual(updated.status, "completed")
            persisted = store.get_scan(record.scan_id)
            self.assertEqual(persisted.status, "completed")
            self.assertEqual(persisted.exit_code, 0)
            self.assertTrue(Path(record.json_report_path or "").exists())
            self.assertIn("scan completed", Path(record.stdout_log_path or "").read_text(encoding="utf-8"))

    def test_subprocess_scan_runner_marks_failed_run_and_keeps_error_message(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                host="localhost:8080",
                root="/srv/moodle",
                config_path="/etc/scanner.yml",
            )
            runner = SubprocessScanRunner(store=store, project_root="e:/scanner", async_mode=False)

            def fake_run(command, cwd, stdout, stderr, text, encoding):
                stderr.write("boom failure")
                return SimpleNamespace(returncode=2)

            with patch("web.services.scan_runner.subprocess.run", side_effect=fake_run):
                updated = runner.start_scan(record)

            self.assertEqual(updated.status, "failed")
            self.assertEqual(updated.exit_code, 2)
            self.assertIn("boom failure", updated.error_message or "")


if __name__ == "__main__":
    import unittest

    unittest.main()
