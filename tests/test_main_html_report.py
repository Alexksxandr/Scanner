from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

import main
from core.models import Result


class MainHtmlReportTests(TestCase):
    def test_html_report_failure_does_not_fail_cli_when_json_is_written(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "root"
            root.mkdir()
            output = Path(tmp_dir) / "scan_result.json"

            scanner = Mock()
            scanner.run.return_value = Result(
                status="ok",
                host="127.0.0.1",
                root=str(root),
                details={},
                cms_data={},
                findings=[],
            )

            with patch("core.scan_service.create_scanner", return_value=scanner), patch(
                "core.scan_service.load_config_yaml",
                return_value={},
            ), patch(
                "core.scan_service.build_html_report",
                side_effect=RuntimeError("template exploded"),
            ), patch("core.scan_service.logger") as logger:
                exit_code = main.main(
                    ["--host", "127.0.0.1", "--root", str(root), "--output", str(output)]
                )

            self.assertEqual(exit_code, 0)
            self.assertTrue(output.exists())
            logger.warning.assert_called_once()

    def test_cli_uses_explicit_config_path_when_provided(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "root"
            root.mkdir()
            output = Path(tmp_dir) / "scan_result.json"
            config_path = Path(tmp_dir) / "custom.yml"
            config_path.write_text("analyzers: {}\n", encoding="utf-8")

            scanner = Mock()
            scanner.run.return_value = Result(
                status="ok",
                host="127.0.0.1",
                root=str(root),
                details={},
                cms_data={},
                findings=[],
            )

            with patch("core.scan_service.create_scanner", return_value=scanner), patch(
                "core.scan_service.load_config_yaml",
                return_value={},
            ) as load_config_yaml, patch(
                "core.scan_service.build_html_report",
                return_value=Path(tmp_dir) / "scan_result.html",
            ):
                exit_code = main.main(
                    [
                        "--host",
                        "127.0.0.1",
                        "--root",
                        str(root),
                        "--output",
                        str(output),
                        "--config",
                        str(config_path),
                    ]
                )

            self.assertEqual(exit_code, 0)
            load_config_yaml.assert_called_once_with(config_path.resolve())


if __name__ == "__main__":
    import unittest

    unittest.main()
