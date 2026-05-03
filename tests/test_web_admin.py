from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from web.app import create_app
from web.services.agent_health import AgentHealthCheckResult
from web.services.result_store import FileScanResultStore


class WebAdminRoutesTests(TestCase):
    def test_agents_status_lists_agents_and_renders_health_results(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            scanner_path, agents_path = _write_config_pair(base_dir)
            store = FileScanResultStore(base_dir / "scans")
            running = store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path=str(scanner_path),
                agent_id="local",
                status="running",
            )
            store.create_scan(
                container="moodle",
                host="",
                root="/bitnami/moodle",
                config_path=str(scanner_path),
                agent_id="local",
                status="queued",
            )
            app = create_app(
                store=store,
                agents_config_path=agents_path,
                scanner_config_path=scanner_path,
            )
            client = TestClient(app)

            page = client.get("/agents")
            self.assertEqual(page.status_code, 200)
            self.assertIn("Local Agent", page.text)
            self.assertIn("not checked", page.text)
            self.assertIn("token_file: /run/secrets/local.token", page.text)
            self.assertIn("Busy", page.text)
            self.assertIn(running.scan_id, page.text)
            self.assertIn("<th>Queued</th>", page.text)
            self.assertIn("<td><strong>1</strong></td>", page.text)

            local = app.state.agent_registry.get_agent("local")
            remote = app.state.agent_registry.get_agent("remote")
            health_results = [
                AgentHealthCheckResult(
                    agent=local,
                    status="online",
                    http_status=200,
                    response_text='{"status":"ok"}',
                    response_time_ms=123,
                ),
                AgentHealthCheckResult(
                    agent=remote,
                    status="offline",
                    response_time_ms=5000,
                    error="timeout",
                ),
            ]

            with patch("web.routes.admin.check_agents_health", return_value=health_results):
                checked = client.post("/agents/check")

            self.assertEqual(checked.status_code, 200)
            self.assertIn("online", checked.text)
            self.assertIn("offline", checked.text)
            self.assertIn("123 ms", checked.text)
            self.assertIn("timeout", checked.text)

    def test_scanner_config_editor_saves_valid_yaml_and_rejects_invalid_yaml(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            scanner_path, agents_path = _write_config_pair(base_dir)
            app = create_app(
                store=FileScanResultStore(base_dir / "scans"),
                agents_config_path=agents_path,
                scanner_config_path=scanner_path,
            )
            client = TestClient(app)

            new_config = "cms:\n  enabled: []\nanalyzers:\n  enabled: []\n  core_vulns:\n    source_name: nvd\n"
            saved = client.post(
                "/config/scanner",
                data={"config_text": new_config, "action": "save"},
            )

            self.assertEqual(saved.status_code, 200)
            self.assertIn("Config saved successfully. Changes will affect new scans.", saved.text)
            self.assertEqual(scanner_path.read_text(encoding="utf-8"), new_config)
            backups = list((base_dir / "backups").glob("scanner-*.yml"))
            self.assertEqual(len(backups), 1)
            self.assertIn("suspicious_files", backups[0].read_text(encoding="utf-8"))

            rejected = client.post(
                "/config/scanner",
                data={"config_text": "cms:\n  enabled: moodle\n", "action": "save"},
            )

            self.assertEqual(rejected.status_code, 400)
            self.assertIn("cms.enabled must be a list", rejected.text)
            self.assertEqual(scanner_path.read_text(encoding="utf-8"), new_config)

    def test_scanner_config_editor_creates_agent_specific_override(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            scanner_path, agents_path = _write_config_pair(base_dir)
            app = create_app(
                store=FileScanResultStore(base_dir / "scans"),
                agents_config_path=agents_path,
                scanner_config_path=scanner_path,
            )
            client = TestClient(app)

            page = client.get("/config/scanner?config_id=remote")
            self.assertEqual(page.status_code, 200)
            self.assertIn("Saving will create a server-specific override for Remote Agent", page.text)
            self.assertIn("suspicious_files", page.text)

            override_text = "cms:\n  enabled: []\nanalyzers:\n  enabled: []\n  web_exposure:\n    max_examples: 1\n"
            saved = client.post(
                "/config/scanner",
                data={"config_id": "remote", "config_text": override_text, "action": "save"},
            )

            override_path = base_dir / "scanner.d" / "remote.yml"
            self.assertEqual(saved.status_code, 200)
            self.assertTrue(override_path.exists())
            self.assertEqual(override_path.read_text(encoding="utf-8"), override_text)
            self.assertIn("suspicious_files", scanner_path.read_text(encoding="utf-8"))

            reopened = client.get("/config/scanner?config_id=remote")
            self.assertEqual(reopened.status_code, 200)
            self.assertIn("max_examples: 1", reopened.text)

    def test_scanner_config_editor_can_remove_agent_override(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            scanner_path, agents_path = _write_config_pair(base_dir)
            override_dir = base_dir / "scanner.d"
            override_dir.mkdir()
            override_path = override_dir / "remote.yml"
            override_path.write_text("cms:\n  enabled: []\nanalyzers:\n  enabled: []\n", encoding="utf-8")
            app = create_app(
                store=FileScanResultStore(base_dir / "scans"),
                agents_config_path=agents_path,
                scanner_config_path=scanner_path,
            )
            client = TestClient(app)

            response = client.post(
                "/config/scanner",
                data={"config_id": "remote", "config_text": override_path.read_text(encoding="utf-8"), "action": "delete_override"},
            )

            self.assertEqual(response.status_code, 200)
            self.assertFalse(override_path.exists())
            backups = list((override_dir / "backups").glob("remote-*.yml"))
            self.assertEqual(len(backups), 1)
            self.assertIn("uses the global scanner config", response.text)

    def test_agents_config_editor_saves_valid_yaml_and_reloads_registry(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            scanner_path, agents_path = _write_config_pair(base_dir)
            app = create_app(
                store=FileScanResultStore(base_dir / "scans"),
                agents_config_path=agents_path,
                scanner_config_path=scanner_path,
            )
            client = TestClient(app)

            new_agents = "\n".join(
                [
                    "agents:",
                    "  - id: new-agent",
                    "    name: New Agent",
                    "    base_url: http://new-agent:8001",
                    "    token_env: SCANNER_AGENT_NEW_TOKEN",
                    "",
                ]
            )
            saved = client.post(
                "/config/agents",
                data={"config_text": new_agents, "action": "save"},
            )

            self.assertEqual(saved.status_code, 200)
            self.assertIn("Config saved successfully. Changes will affect new scans.", saved.text)
            self.assertEqual(app.state.agent_registry.get_agent("new-agent").name, "New Agent")
            launch_page = client.get("/scans/new")
            self.assertIn("New Agent - http://new-agent:8001", launch_page.text)
            backups = list((base_dir / "backups").glob("agents-*.yml"))
            self.assertEqual(len(backups), 1)
            self.assertIn("Local Agent", backups[0].read_text(encoding="utf-8"))

    def test_agents_config_editor_rejects_invalid_yaml_and_shows_inline_token_warning(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            base_dir = Path(tmp_dir)
            scanner_path, agents_path = _write_config_pair(base_dir)
            original_agents = agents_path.read_text(encoding="utf-8")
            app = create_app(
                store=FileScanResultStore(base_dir / "scans"),
                agents_config_path=agents_path,
                scanner_config_path=scanner_path,
            )
            client = TestClient(app)

            rejected = client.post(
                "/config/agents",
                data={
                    "config_text": "agents:\n  - id: broken\n    base_url: localhost:8001\n",
                    "action": "save",
                },
            )

            self.assertEqual(rejected.status_code, 400)
            self.assertIn("valid HTTP URL", rejected.text)
            self.assertEqual(agents_path.read_text(encoding="utf-8"), original_agents)

            inline = client.post(
                "/config/agents",
                data={
                    "config_text": "agents:\n  - id: dev\n    base_url: http://localhost:8001\n    token: inline-secret\n",
                    "action": "validate",
                },
            )

            self.assertEqual(inline.status_code, 200)
            self.assertIn("Inline token", inline.text)


def _write_config_pair(base_dir: Path) -> tuple[Path, Path]:
    scanner_path = base_dir / "scanner.yml"
    agents_path = base_dir / "agents.yml"
    scanner_path.write_text(
        "cms:\n  enabled: []\nanalyzers:\n  enabled: []\n  suspicious_files:\n    max_examples: 5\n",
        encoding="utf-8",
    )
    agents_path.write_text(
        "\n".join(
            [
                "agents:",
                "  - id: local",
                "    name: Local Agent",
                "    base_url: http://localhost:8001",
                "    token_file: /run/secrets/local.token",
                "  - id: remote",
                "    name: Remote Agent",
                "    base_url: http://remote:8001",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return scanner_path, agents_path


if __name__ == "__main__":
    import unittest

    unittest.main()
