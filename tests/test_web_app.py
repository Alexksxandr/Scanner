from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from web.app import create_app
from web.services.agent_registry import AgentConfig, AgentRegistry
from web.services.result_loader import ResultLoader
from web.services.result_store import FileScanResultStore
from web.services.scanner_agent_client import ScannerAgentClientError


class _FakeAgentClient:
    def health(self):
        return {"status": "ok"}

    def get_job_report(self, _job_id: str):
        return b"<html><body>Full report</body></html>"


class _FailingAgentClient:
    def health(self):
        raise ScannerAgentClientError("connection refused")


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
            app = create_app(
                store=store,
                loader=ResultLoader(),
                runner=runner,
                agent_client=_FakeAgentClient(),
                agents_config_path=base_dir / "missing-agents.yml",
            )

            record = store.create_scan(
                container="moodle",
                host="http://localhost:8080",
                root="/srv/moodle",
                config_path=str(base_dir / "scanner.yml"),
                label="Demo target",
            )
            record = store.update_scan(
                record.scan_id,
                agent_job_id="agent-job-1",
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
            store.update_scan(
                record.scan_id,
                status="finished",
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
            app = create_app(
                store=store,
                loader=ResultLoader(),
                runner=runner,
                agent_client=_FakeAgentClient(),
                agents_config_path=Path(tmp_dir) / "missing-agents.yml",
            )
            client = TestClient(app)

            create_response = client.post(
                "/scans",
                data={
                    "container": "moodle",
                    "host": "http://127.0.0.1:8080",
                    "root": "/bitnami/moodle",
                    "config_path": "/etc/scanner.yml",
                    "label": "New job",
                },
                follow_redirects=False,
            )

            self.assertEqual(create_response.status_code, 303)
            self.assertEqual(len(runner.started), 1)
            created = store.list_scans()[0]
            self.assertEqual(created.container, "moodle")
            self.assertEqual(created.status, "running")
            self.assertIsNotNone(created.started_at)
            self.assertIn(created.scan_id, create_response.headers["location"])

            self.assertEqual(client.get("/scans/does-not-exist").status_code, 404)
            self.assertEqual(client.get("/scans/does-not-exist/report").status_code, 404)

    def test_post_scans_queues_request_when_agent_is_busy(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="default",
                status="running",
            )
            runner = _FakeRunner()
            app = create_app(
                store=store,
                loader=ResultLoader(),
                runner=runner,
                agent_client=_FakeAgentClient(),
                agents_config_path=Path(tmp_dir) / "missing-agents.yml",
            )
            client = TestClient(app)

            response = client.post(
                "/scans",
                data={
                    "container": "moodle",
                    "host": "http://127.0.0.1:8080",
                    "root": "/bitnami/moodle",
                    "config_path": "/etc/scanner.yml",
                    "label": "Queued job",
                },
                follow_redirects=False,
            )

            self.assertEqual(response.status_code, 303)
            self.assertEqual(runner.started, [])
            queued = [record for record in store.list_scans() if record.label == "Queued job"][0]
            self.assertEqual(queued.status, "queued")
            self.assertIsNone(queued.started_at)

    def test_dashboard_shows_six_recent_scans(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            store = FileScanResultStore(base_dir / "scans")
            app = create_app(
                store=store,
                loader=ResultLoader(),
                runner=_FakeRunner(),
                agent_client=_FakeAgentClient(),
                agents_config_path=base_dir / "missing-agents.yml",
            )
            for index in range(7):
                store.create_scan(
                    container="moodle",
                    host="",
                    root="/bitnami/moodle",
                    config_path=str(base_dir / "scanner.yml"),
                    label=f"Run {index}",
                )

            response = TestClient(app).get("/")

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.text.count('class="scan-card"'), 6)

    def test_post_scans_saves_selected_agent_metadata(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            checked_urls: list[str] = []

            class _HealthClient:
                def __init__(self, base_url: str) -> None:
                    self.base_url = base_url

                def health(self):
                    checked_urls.append(self.base_url)
                    return {"status": "ok"}

            store = FileScanResultStore(Path(tmp_dir) / "scans")
            runner = _FakeRunner()
            registry = AgentRegistry(
                [
                    AgentConfig(id="server-1", name="Server 1", base_url="http://agent-1:8001"),
                    AgentConfig(id="server-2", name="Server 2", base_url="http://agent-2:8001"),
                ],
                client_factory=_HealthClient,
            )
            app = create_app(store=store, loader=ResultLoader(), runner=runner, agent_registry=registry)
            client = TestClient(app)

            response = client.post(
                "/scans",
                data={
                    "agent_id": "server-2",
                    "container": "moodle",
                    "host": "http://127.0.0.1:8080",
                    "root": "/bitnami/moodle",
                    "config_path": "/etc/scanner.yml",
                    "label": "Remote job",
                },
                follow_redirects=False,
            )

            self.assertEqual(response.status_code, 303)
            self.assertEqual(checked_urls, ["http://agent-2:8001"])
            self.assertEqual(len(runner.started), 1)
            created = store.list_scans()[0]
            self.assertEqual(created.agent_id, "server-2")
            self.assertEqual(created.agent_name, "Server 2")
            self.assertEqual(created.agent_base_url, "http://agent-2:8001")

    def test_report_fetch_uses_agent_base_url_from_scan_metadata(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            report_requests: list[tuple[str, str]] = []

            class _ReportClient:
                def __init__(self, base_url: str) -> None:
                    self.base_url = base_url

                def health(self):
                    return {"status": "ok"}

                def get_job_report(self, job_id: str):
                    report_requests.append((self.base_url, job_id))
                    return b"<html><body>Remote server 2 report</body></html>"

            store = FileScanResultStore(Path(tmp_dir) / "scans")
            registry = AgentRegistry(
                [
                    AgentConfig(id="server-1", name="Server 1", base_url="http://agent-1:8001"),
                    AgentConfig(id="server-2", name="Server 2", base_url="http://agent-2:8001"),
                ],
                client_factory=_ReportClient,
            )
            app = create_app(store=store, loader=ResultLoader(), runner=_FakeRunner(), agent_registry=registry)
            record = store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path="/etc/scanner.yml",
                agent_id="server-2",
                agent_name="Server 2",
                agent_base_url="http://agent-2:8001",
            )
            store.update_scan(record.scan_id, status="finished", agent_job_id="job-2")
            client = TestClient(app)

            response = client.get(f"/scans/{record.scan_id}/report")

            self.assertEqual(response.status_code, 200)
            self.assertIn("Remote server 2 report", response.text)
            self.assertEqual(report_requests, [("http://agent-2:8001", "job-2")])

    def test_post_scans_returns_clear_error_when_agent_is_unavailable(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            runner = _FakeRunner()
            app = create_app(
                store=store,
                loader=ResultLoader(),
                runner=runner,
                agent_client=_FailingAgentClient(),
                agents_config_path=Path(tmp_dir) / "missing-agents.yml",
            )
            client = TestClient(app)

            response = client.post(
                "/scans",
                data={
                    "container": "moodle",
                    "root": "/bitnami/moodle",
                    "host": "",
                    "config_path": "/etc/scanner.yml",
                    "label": "Broken agent",
                },
            )

            self.assertEqual(response.status_code, 502)
            self.assertIn("Scanner-agent is unavailable", response.text)
            self.assertEqual(runner.started, [])

    def test_post_scans_returns_clear_error_when_agent_token_is_misconfigured(self) -> None:
        with TemporaryDirectory() as tmp_dir, patch.dict(os.environ, {}, clear=True):
            store = FileScanResultStore(Path(tmp_dir) / "scans")
            runner = _FakeRunner()
            registry = AgentRegistry(
                [
                    AgentConfig(
                        id="server-1",
                        name="Server 1",
                        base_url="http://agent-1:8001",
                        token_env="SCANNER_AGENT_SERVER_1_TOKEN",
                    )
                ]
            )
            app = create_app(store=store, loader=ResultLoader(), runner=runner, agent_registry=registry)
            client = TestClient(app)

            response = client.post(
                "/scans",
                data={
                    "agent_id": "server-1",
                    "container": "moodle",
                    "root": "/bitnami/moodle",
                    "host": "",
                    "config_path": "/etc/scanner.yml",
                    "label": "Missing token",
                },
            )

            self.assertEqual(response.status_code, 400)
            self.assertIn("Token env variable SCANNER_AGENT_SERVER_1_TOKEN is not set for agent server-1", response.text)
            self.assertEqual(runner.started, [])


if __name__ == "__main__":
    import unittest

    unittest.main()
