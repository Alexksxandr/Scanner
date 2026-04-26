from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from agent.app import create_app
from agent.service import ScannerAgentService
from core.models import Result


class ScannerAgentTests(TestCase):
    def test_agent_creates_job_and_returns_finished_result(self) -> None:
        calls = []

        def fake_run_scan(**kwargs):
            calls.append(kwargs)
            return Result(
                status="ok",
                host=kwargs.get("host") or kwargs["container"],
                root=kwargs["root"],
                target_mode="container",
                target_metadata={
                    "runtime": {"type": "container", "container_name": kwargs["container"]},
                    "container_name": kwargs["container"],
                    "host_provided": bool(kwargs.get("host")),
                },
            )

        with TemporaryDirectory() as tmp_dir:
            service = ScannerAgentService(
                jobs_root=Path(tmp_dir) / "jobs",
                run_scan_func=fake_run_scan,
                run_in_background=False,
            )
            client = TestClient(create_app(service=service, agent_token=""))

            self.assertEqual(client.get("/health").json(), {"status": "ok"})

            created = client.post(
                "/scan",
                json={
                    "container": "moodle",
                    "root": "/bitnami/moodle",
                    "host": "http://host.docker.internal:8080",
                    "config_path": "/app/config/scanner.yml",
                },
            )
            self.assertEqual(created.status_code, 200)
            payload = created.json()
            self.assertEqual(payload["status"], "queued")
            job_id = payload["job_id"]

            status = client.get(f"/jobs/{job_id}")
            self.assertEqual(status.status_code, 200)
            status_body = status.json()
            self.assertEqual(status_body["status"], "finished")
            self.assertTrue(status_body["report_path"].replace("\\", "/").endswith(f"{job_id}/report.json"))
            self.assertTrue(status_body["html_path"].replace("\\", "/").endswith(f"{job_id}/report.html"))

            result = client.get(f"/jobs/{job_id}/result")
            self.assertEqual(result.status_code, 200)
            body = result.json()
            self.assertEqual(body["status"], "finished")
            self.assertEqual(body["result"]["target_mode"], "container")
            self.assertEqual(body["result"]["target_metadata"]["container_name"], "moodle")

            report_path = Path(tmp_dir) / "jobs" / job_id / "report.json"
            html_path = Path(tmp_dir) / "jobs" / job_id / "report.html"
            self.assertTrue(report_path.exists())
            self.assertTrue(html_path.exists())
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8"))["status"], "ok")

            report = client.get(f"/jobs/{job_id}/report")
            self.assertEqual(report.status_code, 200)
            self.assertIn("CMS Security Scan Report", report.text)

        self.assertEqual(calls[0]["container"], "moodle")
        self.assertEqual(calls[0]["root"], "/bitnami/moodle")

    def test_agent_uses_submitted_config_text_snapshot(self) -> None:
        calls = []

        def fake_run_scan(**kwargs):
            calls.append(kwargs)
            return Result(status="ok", host=kwargs["container"], root=kwargs["root"], target_mode="container")

        with TemporaryDirectory() as tmp_dir:
            service = ScannerAgentService(
                jobs_root=Path(tmp_dir) / "jobs",
                run_scan_func=fake_run_scan,
                run_in_background=False,
            )
            client = TestClient(create_app(service=service, agent_token=""))

            created = client.post(
                "/scan",
                json={
                    "container": "moodle",
                    "root": "/bitnami/moodle",
                    "config_path": "/app/config/scanner.yml",
                    "config_text": "cms:\n  enabled: []\n",
                },
            )

            self.assertEqual(created.status_code, 200)
            job_id = created.json()["job_id"]
            config_path = Path(calls[0]["config_path"])
            self.assertEqual(config_path, Path(tmp_dir) / "jobs" / job_id / "scanner.yml")
            self.assertEqual(config_path.read_text(encoding="utf-8"), "cms:\n  enabled: []\n")

    def test_agent_returns_404_for_unknown_job_and_422_for_bad_payload(self) -> None:
        service = ScannerAgentService(run_scan_func=lambda **_kwargs: Result(status="ok"), run_in_background=False)
        client = TestClient(create_app(service=service, agent_token=""))

        pending = service.store.create({"container": "moodle", "root": "/bitnami/moodle"})
        pending_result = client.get(f"/jobs/{pending.job_id}/result")
        self.assertEqual(pending_result.status_code, 409)
        self.assertEqual(pending_result.json()["detail"]["status"], "queued")
        pending_report = client.get(f"/jobs/{pending.job_id}/report")
        self.assertEqual(pending_report.status_code, 409)
        self.assertEqual(pending_report.json()["detail"]["status"], "queued")

        self.assertEqual(client.get("/jobs/missing").status_code, 404)
        self.assertEqual(client.get("/jobs/missing/result").status_code, 404)
        self.assertEqual(client.get("/jobs/missing/report").status_code, 404)
        self.assertEqual(client.post("/scan", json={"root": "/bitnami/moodle"}).status_code, 422)

    def test_agent_token_auth_protects_scan_job_and_report_endpoints(self) -> None:
        def fake_run_scan(**kwargs):
            return Result(
                status="ok",
                host=kwargs.get("host") or kwargs["container"],
                root=kwargs["root"],
                target_mode="container",
            )

        with TemporaryDirectory() as tmp_dir:
            service = ScannerAgentService(
                jobs_root=Path(tmp_dir) / "jobs",
                run_scan_func=fake_run_scan,
                run_in_background=False,
            )
            client = TestClient(create_app(service=service, agent_token="test-secret"))

            self.assertEqual(client.get("/health").status_code, 200)

            missing = client.post("/scan", json={"container": "moodle", "root": "/bitnami/moodle"})
            self.assertEqual(missing.status_code, 401)
            self.assertEqual(missing.json()["detail"], "Missing scanner agent token")

            wrong = client.post(
                "/scan",
                json={"container": "moodle", "root": "/bitnami/moodle"},
                headers={"X-Scanner-Agent-Token": "wrong"},
            )
            self.assertEqual(wrong.status_code, 403)
            self.assertEqual(wrong.json()["detail"], "Invalid scanner agent token")

            created = client.post(
                "/scan",
                json={"container": "moodle", "root": "/bitnami/moodle"},
                headers={"X-Scanner-Agent-Token": "test-secret"},
            )
            self.assertEqual(created.status_code, 200)
            job_id = created.json()["job_id"]

            protected_paths = [
                f"/jobs/{job_id}",
                f"/jobs/{job_id}/result",
                f"/jobs/{job_id}/report",
                f"/jobs/{job_id}/report/html",
            ]
            for path in protected_paths:
                with self.subTest(path=path):
                    self.assertEqual(client.get(path).status_code, 401)
                    self.assertEqual(client.get(path, headers={"X-Scanner-Agent-Token": "wrong"}).status_code, 403)
                    self.assertEqual(client.get(path, headers={"X-Scanner-Agent-Token": "test-secret"}).status_code, 200)

    def test_agent_reads_env_token_for_each_protected_request(self) -> None:
        service = ScannerAgentService(run_scan_func=lambda **_kwargs: Result(status="ok"), run_in_background=False)
        with patch.dict(os.environ, {"SCANNER_AGENT_TOKEN": "first-secret"}, clear=False):
            client = TestClient(create_app(service=service))

            first = client.post(
                "/scan",
                json={"container": "moodle", "root": "/bitnami/moodle"},
                headers={"X-Scanner-Agent-Token": "first-secret"},
            )
            self.assertEqual(first.status_code, 200)

            os.environ["SCANNER_AGENT_TOKEN"] = "second-secret"
            stale = client.post(
                "/scan",
                json={"container": "moodle", "root": "/bitnami/moodle"},
                headers={"X-Scanner-Agent-Token": "first-secret"},
            )
            self.assertEqual(stale.status_code, 403)

            fresh = client.post(
                "/scan",
                json={"container": "moodle", "root": "/bitnami/moodle"},
                headers={"X-Scanner-Agent-Token": "second-secret"},
            )
            self.assertEqual(fresh.status_code, 200)
