from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from web.services.result_loader import ResultLoader
from web.services.result_store import FileScanResultStore
from web.services.agent_runner import ScannerAgentRunner


class _FakeAgentClient:
    def __init__(
        self,
        *,
        create_response: dict | None = None,
        status_sequence: list[dict] | None = None,
        result_payload: dict | None = None,
    ) -> None:
        self.create_response = create_response or {"job_id": "job-1", "status": "queued"}
        self.status_sequence = status_sequence or []
        self.result_payload = result_payload or {"job_id": "job-1", "status": "finished", "result": {}}
        self.status_calls = 0
        self.report_content = b"<html><body>agent report</body></html>"

    def create_scan_job(self, **_kwargs):
        return dict(self.create_response)

    def get_job_status(self, _job_id: str):
        index = min(self.status_calls, len(self.status_sequence) - 1)
        self.status_calls += 1
        return dict(self.status_sequence[index])

    def get_job_result(self, _job_id: str):
        return dict(self.result_payload)

    def get_job_report(self, _job_id: str):
        return self.report_content


class WebServicesTests(TestCase):
    def test_result_store_creates_updates_and_lists_scan_records(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://127.0.0.1:8080",
                root="/srv/moodle",
                config_path="/etc/scanner.yml",
                label="Primary",
            )

            self.assertEqual(record.status, "queued")
            self.assertEqual(record.container, "moodle")
            self.assertTrue(store.meta_path(record.scan_id).exists())
            self.assertTrue(str(record.html_report_path or "").endswith("result.html"))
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
                container="moodle",
                host="http://localhost:8080",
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
            self.assertEqual(summary.result_status, "ok")
            self.assertEqual(summary.target_mode, "unknown")
            self.assertIn('"status": "ok"', summary.raw_json or "")

    def test_result_loader_handles_broken_json_and_missing_report(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost",
                root="/srv/moodle",
                config_path="/etc/scanner.yml",
            )

            missing_summary = ResultLoader().load_summary(record)
            self.assertFalse(missing_summary.available)

            Path(record.json_report_path or "").write_text("{bad json", encoding="utf-8")
            broken_summary = ResultLoader().load_summary(record)
            self.assertFalse(broken_summary.available)
            self.assertIn("corrupted", broken_summary.error or "")

    def test_agent_scan_runner_marks_successful_run_finished(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/bitnami/moodle",
                config_path=str(base_dir / "scanner.yml"),
            )
            client = _FakeAgentClient(
                status_sequence=[
                    {"job_id": "job-1", "status": "running", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": None, "error": None},
                    {"job_id": "job-1", "status": "finished", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": "2026-04-25T10:00:03+00:00", "error": None},
                ],
                result_payload={
                    "job_id": "job-1",
                    "status": "finished",
                    "result": {"status": "ok", "target_mode": "container", "cms_data": {}, "findings": [], "findings_summary": {"count_total": 0}},
                },
            )
            runner = ScannerAgentRunner(store=store, agent_client=client, async_mode=False, poll_interval_seconds=0)

            updated = runner.start_scan(record)

            self.assertEqual(updated.status, "finished")
            persisted = store.get_scan(record.scan_id)
            self.assertEqual(persisted.status, "finished")
            self.assertEqual(persisted.agent_job_id, "job-1")
            self.assertTrue(Path(record.json_report_path or "").exists())
            self.assertTrue(Path(record.html_report_path or "").exists())
            self.assertIn("agent report", Path(record.html_report_path or "").read_text(encoding="utf-8"))
            self.assertIn("Downloaded HTML report", Path(record.stdout_log_path or "").read_text(encoding="utf-8"))
            self.assertIn("finished successfully", Path(record.stdout_log_path or "").read_text(encoding="utf-8"))

    def test_agent_scan_runner_marks_failed_run_and_keeps_error_message(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
            )
            client = _FakeAgentClient(
                status_sequence=[
                    {"job_id": "job-2", "status": "failed", "started_at": "2026-04-25T10:00:00+00:00", "finished_at": "2026-04-25T10:00:01+00:00", "error": "Container not found"},
                ],
            )
            runner = ScannerAgentRunner(store=store, agent_client=client, async_mode=False, poll_interval_seconds=0)

            updated = runner.start_scan(record)

            self.assertEqual(updated.status, "failed")
            self.assertIn("Container not found", updated.error_message or "")
            self.assertIn("Container not found", Path(record.stderr_log_path or "").read_text(encoding="utf-8"))


if __name__ == "__main__":
    import unittest

    unittest.main()
