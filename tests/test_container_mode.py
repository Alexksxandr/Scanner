from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

import main
from core.commands import CommandResult
from core.models import Result
from inventory.cms.moodle.inventory import MoodlePluginsSource


class _FakeContainerFS:
    def __init__(self, root: str = "/var/www/html") -> None:
        self.root = root

    def is_dir(self, path: str) -> bool:
        return path == self.root


class _FakeInventoryFS:
    def exists(self, path: str) -> bool:
        return path == "/var/www/html/admin/cli/uninstall_plugins.php"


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
                return Result(
                    status="ok",
                    host=ctx.host,
                    root=str(ctx.root),
                    target_mode=ctx.target_mode,
                    target_metadata=ctx.target_metadata,
                )

            scanner.run.side_effect = run

            with patch("main.DockerFilesystemAdapter", return_value=_FakeContainerFS()), patch(
                "main.DockerCommandExecutor",
                return_value=Mock(),
            ), patch("main.create_scanner", return_value=scanner), patch(
                "main.load_config_yaml",
                return_value={},
            ), patch(
                "main.build_html_report",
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
                [(["php", "admin/cli/uninstall_plugins.php", "--show-all"], "/var/www/html", 30)],
            )
