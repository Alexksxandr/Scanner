from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from core.exceptions import ScannerRuntimeError
from core.models import Result
from core.scan_service import run_scan


class _FakeContainerFS:
    def is_dir(self, path: str) -> bool:
        return path == "/bitnami/moodle"


class ScanServiceTests(TestCase):
    def test_run_scan_supports_container_mode_without_cli_parser(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            output = Path(tmp_dir) / "report.json"
            scanner = Mock()

            def run(ctx):
                self.assertEqual(ctx.host, "moodle")
                self.assertEqual(ctx.root, "/bitnami/moodle")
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

            with patch("core.scan_service.DockerFilesystemAdapter", return_value=_FakeContainerFS()), patch(
                "core.scan_service.DockerCommandExecutor",
                return_value=Mock(),
            ), patch("core.scan_service.create_scanner", return_value=scanner), patch(
                "core.scan_service.load_config_yaml",
                return_value={},
            ), patch(
                "core.scan_service.build_html_report",
                return_value=output.with_suffix(".html"),
            ), patch("core.scan_service.cleanup_saved_plugin_lists") as cleanup:
                result = run_scan(
                    host=None,
                    root="/bitnami/moodle",
                    container="moodle",
                    output_path=output,
                )

            self.assertEqual(result.status, "ok")
            self.assertTrue(output.exists())
            cleanup.assert_called_once_with()

    def test_run_scan_cleans_temporary_plugin_lists_after_failure(self) -> None:
        scanner = Mock()
        scanner.run.side_effect = RuntimeError("boom")

        with patch("core.scan_service.DockerFilesystemAdapter", return_value=_FakeContainerFS()), patch(
            "core.scan_service.DockerCommandExecutor",
            return_value=Mock(),
        ), patch("core.scan_service.create_scanner", return_value=scanner), patch(
            "core.scan_service.load_config_yaml",
            return_value={},
        ), patch("core.scan_service.cleanup_saved_plugin_lists") as cleanup:
            with self.assertRaises(ScannerRuntimeError):
                run_scan(
                    host=None,
                    root="/bitnami/moodle",
                    container="moodle",
                )

        cleanup.assert_called_once_with()
