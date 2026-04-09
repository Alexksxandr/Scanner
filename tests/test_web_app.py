from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from fastapi.testclient import TestClient

from web.app import create_app
from web.services.result_loader import ResultLoader
from web.services.result_store import FileScanResultStore


class _FakeRunner:
    def __init__(self) -> None:
        self.started = []

    def start_scan(self, record):
        self.started.append(record)
        return record


class WebAppRoutesTests(TestCase):
    def test_routes_render_and_reports_are_accessible(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            runner = _FakeRunner()
            app = create_app(store=store, loader=ResultLoader(), runner=runner)

            record = store.create_scan(
                host="localhost:8080",
                root="/srv/moodle",
                config_path=str(base_dir / "scanner.yml"),
                label="Demo target",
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
                                    "components_summary": {"count_total": 4, "count_core": 3, "count_additional": 1},
                                }
                            ]
                        },
                        "findings": [
                            {
                                "id": "MOODLE-SENSITIVE-WORLD-READABLE",
                                "kind": "misconfig",
                                "message": "Sensitive file is world-readable: config.php",
                                "severity": "medium",
                                "instance_root": "/srv/moodle",
                                "metadata": {"rule": "world_readable"},
                            }
                        ],
                        "findings_summary": {
                            "count_total": 1,
                            "by_severity": {"medium": 1},
                            "by_kind": {"misconfig": 1},
                            "by_rule": {"world_readable": 1},
                        },
                    }
                ),
                encoding="utf-8",
            )
            Path(record.html_report_path or "").write_text("<html><body>Full report</body></html>", encoding="utf-8")
            store.update_scan(
                record.scan_id,
                status="completed",
                started_at="2026-04-09T18:00:00+00:00",
                finished_at="2026-04-09T18:00:03+00:00",
            )

            client = TestClient(app)

            self.assertEqual(client.get("/").status_code, 200)
            self.assertEqual(client.get("/scans").status_code, 200)
            self.assertEqual(client.get("/scans/new").status_code, 200)

            detail = client.get(f"/scans/{record.scan_id}")
            self.assertEqual(detail.status_code, 200)
            self.assertIn("Sensitive file is world-readable: config.php", detail.text)
            self.assertIn("Open HTML report", detail.text)

            report = client.get(f"/scans/{record.scan_id}/report")
            self.assertEqual(report.status_code, 200)
            self.assertIn("Full report", report.text)

            json_response = client.get(f"/scans/{record.scan_id}/json")
            self.assertEqual(json_response.status_code, 200)
            self.assertIn('"status": "ok"', json_response.text)

    def test_post_scans_creates_record_and_missing_routes_return_404(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            runner = _FakeRunner()
            app = create_app(store=store, loader=ResultLoader(), runner=runner)
            client = TestClient(app)

            create_response = client.post(
                "/scans",
                data={
                    "host": "127.0.0.1:8080",
                    "root": "/srv/moodle",
                    "config_path": "/etc/scanner.yml",
                    "label": "New job",
                },
                follow_redirects=False,
            )

            self.assertEqual(create_response.status_code, 303)
            self.assertEqual(len(runner.started), 1)
            created = store.list_scans()[0]
            self.assertIn(created.scan_id, create_response.headers["location"])

            self.assertEqual(client.get("/scans/does-not-exist").status_code, 404)
            self.assertEqual(client.get("/scans/does-not-exist/report").status_code, 404)


if __name__ == "__main__":
    import unittest

    unittest.main()
