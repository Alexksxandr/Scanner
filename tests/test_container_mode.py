from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

import main
from analyzers.engines.web_exposure import WebExposureAnalyzer, _HttpResult
from core.commands import CommandResult
from core.context import ScanContext
from core.models import Instance, Result
from inventory.cms.moodle.inventory import MoodlePluginsSource


class _FakeContainerFS:
    def __init__(self, root: str = "/var/www/html") -> None:
        self.root = root

    def is_dir(self, path: str) -> bool:
        return path == self.root


class _FakeInventoryFS:
    def exists(self, path: str) -> bool:
        return path == "/var/www/html/admin/cli/uninstall_plugins.php"


class _FakeWebFS:
    def __init__(self) -> None:
        self.files = {"/bitnami/moodle/.env": b"APP_KEY=secret\n"}

    def is_dir(self, path: str) -> bool:
        return path == "/bitnami/moodle"

    def is_file(self, path: str) -> bool:
        return path in self.files

    def stat_size(self, path: str) -> int | None:
        data = self.files.get(path)
        return len(data) if data is not None else None

    def read_bytes(self, path: str, max_bytes: int | None = None) -> bytes:
        data = self.files[path]
        return data if max_bytes is None else data[:max_bytes]


class _RecordingExecutor:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], str | None, int | None]] = []

    def run(self, args: list[str], cwd: str | None = None, timeout: int | None = None) -> CommandResult:
        self.calls.append((args, cwd, timeout))
        return CommandResult(returncode=0, stdout="mod_forum Forum\nlocal_demo Demo\n", stderr="")


class ContainerModeTests(TestCase):
    def test_cli_builds_container_scan_context_without_host(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            output = Path(tmp_dir) / "result.json"
            scanner = Mock()

            def run(ctx):
                self.assertEqual(ctx.host, "moodle")
                self.assertEqual(ctx.root, "/var/www/html")
                self.assertEqual(ctx.target_mode, "container")
                self.assertEqual(ctx.target_metadata["container_name"], "moodle")
                self.assertFalse(ctx.target_metadata["host_provided"])
                return Result(
                    status="ok",
                    host=ctx.host,
                    root=str(ctx.root),
                    target_mode=ctx.target_mode,
                    target_metadata=ctx.target_metadata,
                )

            scanner.run.side_effect = run

            with patch("core.scan_service.DockerFilesystemAdapter", return_value=_FakeContainerFS()), patch(
                "core.scan_service.DockerCommandExecutor",
                return_value=Mock(),
            ), patch("core.scan_service.create_scanner", return_value=scanner), patch(
                "core.scan_service.load_config_yaml",
                return_value={},
            ), patch(
                "core.scan_service.build_html_report",
                return_value=output.with_suffix(".html"),
            ):
                exit_code = main.main(
                    ["--container", "moodle", "--root", "/var/www/html", "--output", str(output)]
                )

            self.assertEqual(exit_code, 0)
            self.assertTrue(output.exists())

    def test_moodle_plugin_source_runs_cli_through_executor_with_container_cwd(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            executor = _RecordingExecutor()
            source = MoodlePluginsSource(
                "/var/www/html",
                fs=_FakeInventoryFS(),
                executor=executor,
                data_dir=tmp_dir,
            )

            data = source.fetch_all()

            self.assertEqual(data["parsed"], ["mod_forum", "local_demo"])
            self.assertEqual(
                executor.calls,
                [([source.php_cmd, "admin/cli/uninstall_plugins.php", "--show-all"], "/var/www/html", 30)],
            )

    def test_web_exposure_compares_http_body_with_container_file_from_fs(self) -> None:
        ctx = ScanContext(
            host="moodle.example.test",
            root="/bitnami/moodle",
            config={
                "analyzers": {
                    "web_exposure": {
                        "schemes": ["http"],
                        "cms": {
                            "moodle": {
                                "enabled": True,
                                "default_paths": [".env"],
                            }
                        },
                    }
                }
            },
            config_path=Path("scanner.yml"),
            target_mode="container",
            fs=_FakeWebFS(),
            executor=Mock(),
            target_metadata={"container_name": "moodle", "host_provided": True},
        )
        result = Result(
            status="ok",
            host=ctx.host,
            root=str(ctx.root),
            cms_data={"moodle": [Instance(cms_name="moodle", root_path="/bitnami/moodle")]},
        )

        with patch(
            "analyzers.engines.web_exposure._request_url",
            return_value=_HttpResult(
                status_code=200,
                content_type="text/plain",
                content_length=15,
                final_url="http://moodle.example.test/.env",
                body=b"APP_KEY=secret\n",
                truncated=False,
            ),
        ):
            findings = WebExposureAnalyzer().run(ctx, result)

        regular = [finding for finding in findings if finding.id == "MOODLE-WEB-EXPOSURE-ENV"]
        self.assertEqual(len(regular), 1)
        self.assertEqual(regular[0].evidence["path"], "/bitnami/moodle/.env")
        self.assertEqual(regular[0].metadata["relative_path"], ".env")

    def test_web_exposure_skips_container_mode_when_host_was_not_provided(self) -> None:
        ctx = ScanContext(
            host="moodle",
            root="/bitnami/moodle",
            config={
                "analyzers": {
                    "web_exposure": {
                        "schemes": ["http"],
                        "cms": {"moodle": {"enabled": True, "default_paths": [".env"]}},
                    }
                }
            },
            config_path=Path("scanner.yml"),
            target_mode="container",
            fs=_FakeWebFS(),
            executor=Mock(),
            target_metadata={"container_name": "moodle", "host_provided": False},
        )
        result = Result(
            status="ok",
            host=ctx.host,
            root=str(ctx.root),
            cms_data={"moodle": [Instance(cms_name="moodle", root_path="/bitnami/moodle")]},
        )

        with patch("analyzers.engines.web_exposure._request_url") as request_url:
            findings = WebExposureAnalyzer().run(ctx, result)

        self.assertEqual(findings, [])
        request_url.assert_not_called()
