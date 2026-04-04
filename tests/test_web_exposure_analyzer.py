from __future__ import annotations

import threading
import unittest
from contextlib import contextmanager
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from analyzers.cms.moodle.web_exposure import build_service_finding as build_moodle_service_finding
from analyzers.engines.suspicious_files import SuspiciousFilesAnalyzer
from analyzers.engines.web_exposure import WebExposureAnalyzer
from core.config_loader import _load_config_yaml_fallback
from core.context import ScanContext
from core.models import Component, Finding, Instance, Result


def _make_handler(root: Path, overrides: dict[str, tuple[int, dict[str, str], bytes]]):
    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(root), **kwargs)

        def do_GET(self) -> None:
            route = overrides.get(self.path)
            if route is None:
                return super().do_GET()

            status_code, headers, body = route
            self.send_response(status_code)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:  # noqa: A003
            return

    return Handler


@contextmanager
def _serve_directory(root: Path, overrides: dict[str, tuple[int, dict[str, str], bytes]] | None = None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(root, overrides or {}))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host = f"127.0.0.1:{server.server_address[1]}"
        yield host
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def _build_config(**web_exposure: object) -> dict[str, object]:
    config = {
        "analyzers": {
            "web_exposure": {
                "timeout_seconds": 5,
                "max_compare_bytes": 65536,
                "follow_redirects": False,
                "schemes": ["http"],
                "max_examples": 10,
                "cms": {
                    "moodle": {
                        "enabled": True,
                        "emit_component_php_presence_findings": False,
                        "default_paths": [
                            ".env",
                            ".env.local",
                            ".env.production",
                            ".git/HEAD",
                            "config.php.bak",
                            "config.php~",
                            "config.php.old",
                            "config.php.orig",
                            "dump.sql",
                            "db.sql",
                            "database.sql",
                            "backup.sql",
                            "backup.zip",
                            "site.zip",
                            "backup.tar.gz",
                            "debug.log",
                        ],
                    }
                },
            }
        }
    }
    cms_keys = {
        "default_paths",
        "emit_component_php_presence_findings",
    }
    for key, value in web_exposure.items():
        if key in cms_keys:
            config["analyzers"]["web_exposure"]["cms"]["moodle"][key] = value
        else:
            config["analyzers"]["web_exposure"][key] = value
    return config


def _build_context(root: Path, host: str, config: dict[str, object]) -> ScanContext:
    return ScanContext(host=host, root=root, config=config, config_path=root / "scanner.yml")


def _build_result(
    root: Path,
    findings: list[Finding] | None = None,
    components: list[Component] | None = None,
) -> Result:
    return Result(
        status="ok",
        host="127.0.0.1",
        root=str(root),
        cms_data={"moodle": [Instance(cms_name="moodle", root_path=str(root), components=components or [])]},
        findings=findings or [],
    )


class WebExposureAnalyzerTests(unittest.TestCase):
    def test_moodle_service_builder_applies_component_payload_without_mutating_after_creation(self) -> None:
        candidate = SimpleNamespace(
            scope="component",
            php_file_type="version_php",
            relative_path="mod/forum/version.php",
            file_kind="component_version_php",
            source="component_candidate",
            file_path=Path("/srv/moodle/mod/forum/version.php"),
            component_name="wrong_forum",
            component_type="wrong_type",
            component_path="wrong/path",
            component_classification="wrong_classification",
        )
        http_result = SimpleNamespace(
            status_code=403,
            content_type="text/html; charset=utf-8",
            final_url="http://example.test/mod/forum/version.php",
            body=b"",
            content_length=0,
        )

        finding = build_moodle_service_finding(
            prefix="MOODLE",
            instance_root=Path("/srv/moodle"),
            candidate=candidate,
            url="http://example.test/mod/forum/version.php",
            http_result=http_result,
            exposure_mode="restricted",
            match_type=None,
            matched_bytes=0,
            component_payload={
                "component_name": "forum",
                "component_type": "mod",
                "component_path": "mod/forum",
            },
        )

        self.assertEqual(finding.component_name, "forum")
        self.assertEqual(finding.metadata["component_name"], "forum")
        self.assertEqual(finding.metadata["component_type"], "mod")
        self.assertEqual(finding.metadata["component_path"], "mod/forum")
        self.assertNotEqual(finding.metadata["component_name"], "wrong_forum")

    def test_suspicious_files_analyzer_emits_rule_metadata(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            env_path = root / ".env"
            env_path.write_bytes(b"APP_KEY=secret\n")

            ctx = ScanContext(host="127.0.0.1", root=root, config={"analyzers": {"suspicious_files": {"cms": {"moodle": {"enabled": True}}}}}, config_path=root / "scanner.yml")
            result = _build_result(root)

            findings = SuspiciousFilesAnalyzer().run(ctx, result)

            env_findings = [item for item in findings if item.id == "MOODLE-SUSPICIOUS-ENV-FILE"]
            self.assertEqual(len(env_findings), 1)
            self.assertEqual(env_findings[0].metadata["rule"], "env")
            self.assertEqual(env_findings[0].metadata["file_kind"], "env")
            self.assertEqual(env_findings[0].metadata["relative_path"], ".env")

    def test_suspicious_files_summary_counts_critical_bulk_and_nested_paths(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            (root / ".env").write_bytes(b"APP_KEY=secret\n")
            (root / "config.php.bak").write_bytes(b"<?php\n")
            (root / "debug.log").write_bytes(b"log\n")

            backups_dir = root / "backups"
            backups_dir.mkdir(parents=True, exist_ok=True)
            (backups_dir / "moodle.sql").write_bytes(b"CREATE TABLE mdl_user(id INT);\n")

            permissions_dir = root / "permissions_test"
            permissions_dir.mkdir(parents=True, exist_ok=True)
            (permissions_dir / ".env.secret").write_bytes(b"SECRET=1\n")

            ctx = ScanContext(
                host="127.0.0.1",
                root=root,
                config={"analyzers": {"suspicious_files": {"cms": {"moodle": {"enabled": True}}}}},
                config_path=root / "scanner.yml",
            )
            result = _build_result(root)

            findings = SuspiciousFilesAnalyzer().run(ctx, result)

            suspicious_file_findings = [
                item
                for item in findings
                if item.kind == "suspicious" and item.id != "MOODLE-SUSPICIOUS-FILES-SUMMARY"
            ]
            self.assertEqual(len(suspicious_file_findings), 5)

            summaries = [item for item in findings if item.id == "MOODLE-SUSPICIOUS-FILES-SUMMARY"]
            self.assertEqual(len(summaries), 1)

            summary = summaries[0]
            self.assertEqual(summary.metadata["count_total"], 5)
            self.assertEqual(
                summary.metadata["by_file_kind"],
                {"env": 2, "config_backup": 1, "log": 1, "sql_dump": 1},
            )
            self.assertEqual(
                summary.metadata["top_directories"],
                {"<root>": 3, "backups": 1, "permissions_test": 1},
            )
            self.assertEqual(
                summary.metadata["examples"],
                [
                    ".env",
                    "config.php.bak",
                    "debug.log",
                    "backups/moodle.sql",
                    "permissions_test/.env.secret",
                ],
            )

    def test_suspicious_files_summary_includes_git_directory_finding(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            git_dir = root / ".git"
            git_dir.mkdir(parents=True, exist_ok=True)

            ctx = ScanContext(
                host="127.0.0.1",
                root=root,
                config={"analyzers": {"suspicious_files": {"cms": {"moodle": {"enabled": True}}}}},
                config_path=root / "scanner.yml",
            )
            result = _build_result(root)

            findings = SuspiciousFilesAnalyzer().run(ctx, result)

            git_findings = [item for item in findings if item.id == "MOODLE-SUSPICIOUS-GIT-DIR"]
            self.assertEqual(len(git_findings), 1)
            self.assertEqual(git_findings[0].metadata["rule"], "git_dir")
            self.assertEqual(git_findings[0].metadata["file_kind"], "git_dir")
            self.assertEqual(git_findings[0].metadata["relative_path"], ".git")

            summaries = [item for item in findings if item.id == "MOODLE-SUSPICIOUS-FILES-SUMMARY"]
            self.assertEqual(len(summaries), 1)

            summary = summaries[0]
            self.assertEqual(summary.metadata["count_total"], 1)
            self.assertEqual(summary.metadata["by_file_kind"], {"git_dir": 1})
            self.assertEqual(summary.metadata["top_directories"], {"<root>": 1})
            self.assertEqual(summary.metadata["examples"], [".git"])

    def test_verified_env_is_deduplicated_and_uses_exact_match(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            env_path = root / ".env"
            env_path.write_bytes(b"APP_KEY=secret\r\nDEBUG=false\r\n")

            suspicious = Finding(
                id="MOODLE-SUSPICIOUS-ENV-FILE",
                kind="suspicious",
                message="Suspicious file found: .env",
                severity="high",
                instance_root=str(root),
                evidence={"path": str(env_path.resolve())},
            )

            overrides = {
                "/.env": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    b"APP_KEY=secret\nDEBUG=false\n",
                )
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(root, host, _build_config())
                result = _build_result(root, findings=[suspicious])

                findings = WebExposureAnalyzer().run(ctx, result)

            exposure_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ENV"]
            self.assertEqual(len(exposure_findings), 1)

            exposure = exposure_findings[0]
            self.assertEqual(exposure.kind, "web_exposure")
            self.assertEqual(exposure.metadata["source"], "suspicious_finding")
            self.assertEqual(exposure.metadata["match_type"], "exact")
            self.assertEqual(exposure.metadata["confidence"], "high")
            self.assertEqual(exposure.metadata["status_code"], 200)
            self.assertEqual(exposure.metadata["response_bytes_read"], len(b"APP_KEY=secret\nDEBUG=false\n"))
            self.assertEqual(exposure.metadata["response_content_length"], len(b"APP_KEY=secret\nDEBUG=false\n"))
            self.assertEqual(exposure.evidence["matched_bytes"], len(b"APP_KEY=secret\nDEBUG=false"))

            summaries = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-SUMMARY"]
            self.assertEqual(len(summaries), 1)
            self.assertEqual(summaries[0].metadata["count_total"], 1)

    def test_php_service_findings_include_root_source_component_restricted_and_summary(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            root_config = root / "config.php"
            root_config_bytes = b"<?php\n$CFG = new stdClass();\n"
            root_config.write_bytes(root_config_bytes)

            component_dir = root / "mod" / "forum"
            component_dir.mkdir(parents=True, exist_ok=True)
            component_version = component_dir / "version.php"
            component_version.write_bytes(b"<?php\n$plugin->version = 2025030100;\n")

            component = Component(
                type="mod",
                name="forum",
                version="1.0",
                path=str(component_dir),
            )

            overrides = {
                "/config.php": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    root_config_bytes,
                ),
                "/mod/forum/version.php": (
                    403,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"",
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(
                        default_paths=[],
                        emit_component_php_presence_findings=True,
                    ),
                )
                result = _build_result(root, components=[component])

                findings = WebExposureAnalyzer().run(ctx, result)

            root_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ROOT-CONFIG-SOURCE"]
            self.assertEqual(len(root_findings), 1)
            self.assertEqual(root_findings[0].severity, "high")
            self.assertEqual(root_findings[0].metadata["scope"], "root")
            self.assertEqual(root_findings[0].metadata["php_file_type"], "config_php")
            self.assertEqual(root_findings[0].metadata["exposure_mode"], "source_exposed")
            self.assertEqual(root_findings[0].metadata["file_kind"], "root_config_php")
            self.assertIsNone(root_findings[0].component_name)

            component_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-VERSION-RESTRICTED"]
            self.assertEqual(len(component_findings), 1)
            self.assertEqual(component_findings[0].severity, "low")
            self.assertEqual(component_findings[0].component_name, "forum")
            self.assertEqual(component_findings[0].metadata["scope"], "component")
            self.assertEqual(component_findings[0].metadata["php_file_type"], "version_php")
            self.assertEqual(component_findings[0].metadata["exposure_mode"], "restricted")
            self.assertEqual(component_findings[0].metadata["component_name"], "forum")
            self.assertEqual(component_findings[0].metadata["component_type"], "mod")
            self.assertEqual(component_findings[0].metadata["component_path"], "mod/forum")

            summaries = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-SUMMARY"]
            self.assertEqual(len(summaries), 1)
            summary = summaries[0]
            self.assertEqual(summary.metadata["by_exposure_mode"], {"source_exposed": 1, "restricted": 1})
            self.assertEqual(summary.metadata["by_scope"], {"root": 1, "component": 1})
            self.assertEqual(summary.metadata["by_php_file_type"], {"config_php": 1, "version_php": 1})
            self.assertEqual(summary.metadata["examples"][0]["exposure_mode"], "source_exposed")
            self.assertEqual(summary.metadata["examples"][0]["scope"], "root")
            self.assertEqual(summary.metadata["examples"][1]["exposure_mode"], "restricted")
            self.assertEqual(summary.metadata["examples"][1]["scope"], "component")

    def test_component_path_equal_to_instance_root_is_not_treated_as_component_candidate(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            root_config = root / "config.php"
            root_config_bytes = b"<?php\n$CFG = new stdClass();\n"
            root_config.write_bytes(root_config_bytes)

            root_level_component = Component(
                type="local",
                name="root_level_component",
                version="1.0",
                path=str(root),
            )

            overrides = {
                "/config.php": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    root_config_bytes,
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(default_paths=[]),
                )
                result = _build_result(root, components=[root_level_component])

                findings = WebExposureAnalyzer().run(ctx, result)

            root_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ROOT-CONFIG-SOURCE"]
            self.assertEqual(len(root_findings), 1)
            self.assertIsNone(root_findings[0].component_name)

            component_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-CONFIG-SOURCE"]
            self.assertEqual(component_findings, [])

    def test_component_php_accessible_is_suppressed_by_default_for_version_and_config(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            component_dir = root / "mod" / "forum"
            component_dir.mkdir(parents=True, exist_ok=True)
            version_path = component_dir / "version.php"
            version_path.write_bytes(b"<?php\n$plugin->version = 2025030100;\n")
            config_path = component_dir / "config.php"
            config_path.write_bytes(b"<?php\nrequire('../../config.php');\n")

            component = Component(
                type="mod",
                name="forum",
                version="1.0",
                path=str(component_dir),
            )

            overrides = {
                "/mod/forum/version.php": (
                    200,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"<html>plugin page</html>",
                ),
                "/mod/forum/config.php": (
                    200,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"<html>config page</html>",
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(default_paths=[]),
                )
                result = _build_result(root, components=[component])

                findings = WebExposureAnalyzer().run(ctx, result)

            version_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-VERSION-ACCESSIBLE"]
            config_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-CONFIG-ACCESSIBLE"]
            self.assertEqual(version_findings, [])
            self.assertEqual(config_findings, [])

    def test_component_php_restricted_is_suppressed_by_default_for_version_and_config(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            component_dir = root / "mod" / "forum"
            component_dir.mkdir(parents=True, exist_ok=True)
            version_path = component_dir / "version.php"
            version_path.write_bytes(b"<?php\n$plugin->version = 2025030100;\n")
            config_path = component_dir / "config.php"
            config_path.write_bytes(b"<?php\nrequire('../../config.php');\n")

            component = Component(
                type="mod",
                name="forum",
                version="1.0",
                path=str(component_dir),
            )

            overrides = {
                "/mod/forum/version.php": (
                    403,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"",
                ),
                "/mod/forum/config.php": (
                    403,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"",
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(default_paths=[]),
                )
                result = _build_result(root, components=[component])

                findings = WebExposureAnalyzer().run(ctx, result)

            version_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-VERSION-RESTRICTED"]
            config_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-CONFIG-RESTRICTED"]
            self.assertEqual(version_findings, [])
            self.assertEqual(config_findings, [])

    def test_component_php_accessible_presence_findings_can_be_enabled_by_config(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            component_dir = root / "mod" / "forum"
            component_dir.mkdir(parents=True, exist_ok=True)
            version_path = component_dir / "version.php"
            version_path.write_bytes(b"<?php\n$plugin->version = 2025030100;\n")
            config_path = component_dir / "config.php"
            config_path.write_bytes(b"<?php\nrequire('../../config.php');\n")

            component = Component(
                type="mod",
                name="forum",
                version="1.0",
                path=str(component_dir),
            )

            overrides = {
                "/mod/forum/version.php": (
                    200,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"<html>plugin page</html>",
                ),
                "/mod/forum/config.php": (
                    200,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"<html>config page</html>",
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(
                        default_paths=[],
                        emit_component_php_presence_findings=True,
                    ),
                )
                result = _build_result(root, components=[component])

                findings = WebExposureAnalyzer().run(ctx, result)

            version_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-VERSION-ACCESSIBLE"]
            config_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-CONFIG-ACCESSIBLE"]
            self.assertEqual(len(version_findings), 1)
            self.assertEqual(len(config_findings), 1)
            self.assertEqual(version_findings[0].metadata["exposure_mode"], "accessible")
            self.assertEqual(config_findings[0].metadata["exposure_mode"], "accessible")

    def test_component_php_restricted_presence_findings_can_be_enabled_by_config(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            component_dir = root / "mod" / "forum"
            component_dir.mkdir(parents=True, exist_ok=True)
            version_path = component_dir / "version.php"
            version_path.write_bytes(b"<?php\n$plugin->version = 2025030100;\n")
            config_path = component_dir / "config.php"
            config_path.write_bytes(b"<?php\nrequire('../../config.php');\n")

            component = Component(
                type="mod",
                name="forum",
                version="1.0",
                path=str(component_dir),
            )

            overrides = {
                "/mod/forum/version.php": (
                    403,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"",
                ),
                "/mod/forum/config.php": (
                    403,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"",
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(
                        default_paths=[],
                        emit_component_php_presence_findings=True,
                    ),
                )
                result = _build_result(root, components=[component])

                findings = WebExposureAnalyzer().run(ctx, result)

            version_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-VERSION-RESTRICTED"]
            config_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-CONFIG-RESTRICTED"]
            self.assertEqual(len(version_findings), 1)
            self.assertEqual(len(config_findings), 1)
            self.assertEqual(version_findings[0].metadata["exposure_mode"], "restricted")
            self.assertEqual(config_findings[0].metadata["exposure_mode"], "restricted")

    def test_component_relative_dot_path_is_supported_as_legacy_fallback(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            component_dir = root / "mod" / "forum"
            component_dir.mkdir(parents=True, exist_ok=True)
            config_path = component_dir / "config.php"
            config_bytes = b"<?php\nrequire('../../config.php');\n"
            config_path.write_bytes(config_bytes)

            component = Component(
                type="mod",
                name="forum",
                version="1.0",
                path="./mod/forum",
            )

            overrides = {
                "/mod/forum/config.php": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    config_bytes,
                )
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(default_paths=[]),
                )
                result = _build_result(root, components=[component])

                findings = WebExposureAnalyzer().run(ctx, result)

            exposure_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-CONFIG-SOURCE"]
            self.assertEqual(len(exposure_findings), 1)
            self.assertEqual(exposure_findings[0].metadata["component_path"], "mod/forum")

    def test_component_php_source_exposure_is_emitted_without_presence_flag(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            component_dir = root / "mod" / "forum"
            component_dir.mkdir(parents=True, exist_ok=True)
            version_path = component_dir / "version.php"
            version_bytes = b"<?php\n$plugin->version = 2025030100;\n"
            version_path.write_bytes(version_bytes)
            config_path = component_dir / "config.php"
            config_bytes = b"<?php\nrequire('../../config.php');\n"
            config_path.write_bytes(config_bytes)

            component = Component(
                type="mod",
                name="forum",
                version="1.0",
                path=str(component_dir),
            )

            overrides = {
                "/mod/forum/version.php": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    version_bytes,
                ),
                "/mod/forum/config.php": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    config_bytes,
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(default_paths=[]),
                )
                result = _build_result(root, components=[component])

                findings = WebExposureAnalyzer().run(ctx, result)

            version_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-VERSION-SOURCE"]
            config_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-COMPONENT-CONFIG-SOURCE"]
            self.assertEqual(len(version_findings), 1)
            self.assertEqual(len(config_findings), 1)
            self.assertEqual(version_findings[0].metadata["exposure_mode"], "source_exposed")
            self.assertEqual(config_findings[0].metadata["exposure_mode"], "source_exposed")

    def test_root_php_accessible_without_source_match_does_not_create_finding(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            config_path = root / "config.php"
            config_path.write_bytes(b"<?php\n$CFG = new stdClass();\n")
            version_path = root / "version.php"
            version_path.write_bytes(b"<?php\n$version = 2025030100;\n")

            overrides = {
                "/config.php": (
                    200,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"<html>config page</html>",
                ),
                "/version.php": (
                    200,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"<html>version page</html>",
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(default_paths=[]),
                )
                result = _build_result(root)

                findings = WebExposureAnalyzer().run(ctx, result)

            config_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ROOT-CONFIG-ACCESSIBLE"]
            version_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ROOT-VERSION-ACCESSIBLE"]
            self.assertEqual(config_findings, [])
            self.assertEqual(version_findings, [])

    def test_root_php_restricted_does_not_create_finding(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            config_path = root / "config.php"
            config_path.write_bytes(b"<?php\n$CFG = new stdClass();\n")
            version_path = root / "version.php"
            version_path.write_bytes(b"<?php\n$version = 2025030100;\n")

            overrides = {
                "/config.php": (
                    403,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"",
                ),
                "/version.php": (
                    403,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"",
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(default_paths=[]),
                )
                result = _build_result(root)

                findings = WebExposureAnalyzer().run(ctx, result)

            config_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ROOT-CONFIG-RESTRICTED"]
            version_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ROOT-VERSION-RESTRICTED"]
            summaries = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-SUMMARY"]
            self.assertEqual(config_findings, [])
            self.assertEqual(version_findings, [])
            self.assertEqual(summaries, [])
            self.assertEqual(findings, [])

    def test_root_php_source_exposure_is_emitted_only_for_matched_content(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            config_path = root / "config.php"
            config_bytes = b"<?php\n$CFG = new stdClass();\n"
            config_path.write_bytes(config_bytes)
            version_path = root / "version.php"
            version_bytes = b"<?php\n$version = 2025030100;\n"
            version_path.write_bytes(version_bytes)

            overrides = {
                "/config.php": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    config_bytes,
                ),
                "/version.php": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    version_bytes,
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(default_paths=[]),
                )
                result = _build_result(root)

                findings = WebExposureAnalyzer().run(ctx, result)

            config_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ROOT-CONFIG-SOURCE"]
            version_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ROOT-VERSION-SOURCE"]
            self.assertEqual(len(config_findings), 1)
            self.assertEqual(len(version_findings), 1)
            self.assertEqual(config_findings[0].metadata["exposure_mode"], "source_exposed")
            self.assertEqual(version_findings[0].metadata["exposure_mode"], "source_exposed")

    def test_mismatched_response_does_not_create_finding(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            env_path = root / ".env"
            env_path.write_text("APP_KEY=secret\nDEBUG=false\n", encoding="utf-8")

            overrides = {
                "/.env": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    b"APP_KEY=other\nDEBUG=true\n",
                )
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(root, host, _build_config())
                result = _build_result(root)

                findings = WebExposureAnalyzer().run(ctx, result)

            self.assertEqual(findings, [])

    def test_large_binary_file_uses_prefix_match(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            archive_path = root / "backup.zip"
            archive_bytes = (bytes(range(256)) * 4) + b"tail"
            archive_path.write_bytes(archive_bytes)

            with _serve_directory(root) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(
                        timeout_seconds=5,
                        max_compare_bytes=64,
                        follow_redirects=False,
                        schemes=["http"],
                        default_paths=["backup.zip"],
                        max_examples=10,
                    ),
                )
                result = _build_result(root)

                findings = WebExposureAnalyzer().run(ctx, result)

            exposure_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ARCHIVE"]
            self.assertEqual(len(exposure_findings), 1)
            self.assertEqual(exposure_findings[0].metadata["match_type"], "prefix")
            self.assertEqual(exposure_findings[0].metadata["confidence"], "medium")
            self.assertEqual(exposure_findings[0].metadata["response_bytes_read"], 64)
            self.assertEqual(exposure_findings[0].metadata["response_content_length"], len(archive_bytes))
            self.assertEqual(exposure_findings[0].evidence["matched_bytes"], 64)

    def test_suspicious_archive_uses_web_exposure_severity_policy(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            archive_path = root / "backup.zip"
            archive_bytes = b"PK\x03\x04archive-data"
            archive_path.write_bytes(archive_bytes)

            suspicious = Finding(
                id="MOODLE-SUSPICIOUS-ARCHIVE-FILE",
                kind="suspicious",
                message="Suspicious file found: backup.zip",
                severity="low",
                instance_root=str(root),
                metadata={
                    "rule": "archive",
                    "file_kind": "archive",
                    "relative_path": "backup.zip",
                },
                evidence={"path": str(archive_path.resolve())},
            )

            overrides = {
                "/backup.zip": (
                    200,
                    {"Content-Type": "application/zip"},
                    archive_bytes,
                )
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(
                        timeout_seconds=5,
                        max_compare_bytes=65536,
                        follow_redirects=False,
                        schemes=["http"],
                        default_paths=[],
                        max_examples=10,
                    ),
                )
                result = _build_result(root, findings=[suspicious])

                findings = WebExposureAnalyzer().run(ctx, result)

            exposure_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-ARCHIVE"]
            self.assertEqual(len(exposure_findings), 1)
            self.assertEqual(exposure_findings[0].severity, "high")
            self.assertEqual(exposure_findings[0].metadata["source"], "suspicious_finding")

    def test_suspicious_metadata_overrides_local_sql_reclassification(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            lib_dir = root / "lib"
            lib_dir.mkdir(parents=True, exist_ok=True)
            sql_path = lib_dir / "backup.sql"
            sql_bytes = b"CREATE TABLE mdl_user(id INT);\n"
            sql_path.write_bytes(sql_bytes)

            suspicious = Finding(
                id="MOODLE-SUSPICIOUS-SQL-DUMP",
                kind="suspicious",
                message="Suspicious file found: backup.sql",
                severity="high",
                instance_root=str(root),
                metadata={
                    "rule": "sql_dump",
                    "file_kind": "sql_dump",
                    "relative_path": "lib/backup.sql",
                },
                evidence={"path": str(sql_path.resolve())},
            )

            overrides = {
                "/lib/backup.sql": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    sql_bytes,
                )
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(
                        timeout_seconds=5,
                        max_compare_bytes=65536,
                        follow_redirects=False,
                        schemes=["http"],
                        default_paths=[],
                        max_examples=10,
                    ),
                )
                result = _build_result(root, findings=[suspicious])

                findings = WebExposureAnalyzer().run(ctx, result)

            exposure_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-SQL-DUMP"]
            self.assertEqual(len(exposure_findings), 1)
            self.assertEqual(exposure_findings[0].metadata["rule"], "sql_dump")
            self.assertEqual(exposure_findings[0].metadata["source"], "suspicious_finding")
            self.assertEqual(exposure_findings[0].metadata["relative_path"], "lib/backup.sql")

    def test_default_path_lib_backup_sql_is_classified_as_sql_dump(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            lib_dir = root / "lib"
            lib_dir.mkdir(parents=True, exist_ok=True)
            sql_path = lib_dir / "backup.sql"
            sql_bytes = b"CREATE TABLE mdl_course(id INT);\n"
            sql_path.write_bytes(sql_bytes)

            overrides = {
                "/lib/backup.sql": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    sql_bytes,
                )
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(
                        timeout_seconds=5,
                        max_compare_bytes=65536,
                        follow_redirects=False,
                        schemes=["http"],
                        default_paths=["lib/backup.sql"],
                        max_examples=10,
                    ),
                )
                result = _build_result(root)

                findings = WebExposureAnalyzer().run(ctx, result)

            exposure_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-SQL-DUMP"]
            self.assertEqual(len(exposure_findings), 1)
            self.assertEqual(exposure_findings[0].metadata["rule"], "sql_dump")
            self.assertEqual(exposure_findings[0].metadata["source"], "default_path")
            self.assertEqual(exposure_findings[0].metadata["relative_path"], "lib/backup.sql")

    def test_git_head_verified_exposure_has_high_severity(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            git_dir = root / ".git"
            git_dir.mkdir(parents=True, exist_ok=True)
            head_path = git_dir / "HEAD"
            head_bytes = b"ref: refs/heads/main\n"
            head_path.write_bytes(head_bytes)

            overrides = {
                "/.git/HEAD": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    head_bytes,
                )
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(
                        timeout_seconds=5,
                        max_compare_bytes=65536,
                        follow_redirects=False,
                        schemes=["http"],
                        default_paths=[".git/HEAD"],
                        max_examples=10,
                    ),
                )
                result = _build_result(root)

                findings = WebExposureAnalyzer().run(ctx, result)

            exposure_findings = [item for item in findings if item.id == "MOODLE-WEB-EXPOSURE-GIT-HEAD"]
            self.assertEqual(len(exposure_findings), 1)
            self.assertEqual(exposure_findings[0].severity, "high")

    def test_redirect_is_not_followed_when_follow_redirects_is_false(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            env_path = root / ".env"
            env_path.write_bytes(b"APP_KEY=secret\nDEBUG=false\n")

            overrides = {
                "/.env": (
                    302,
                    {"Location": "/login"},
                    b"",
                ),
                "/login": (
                    200,
                    {"Content-Type": "text/plain; charset=utf-8"},
                    b"APP_KEY=secret\nDEBUG=false\n",
                ),
            }

            with _serve_directory(root, overrides) as host:
                ctx = _build_context(
                    root,
                    host,
                    _build_config(
                        timeout_seconds=5,
                        max_compare_bytes=65536,
                        follow_redirects=False,
                        schemes=["http"],
                        default_paths=[".env"],
                        max_examples=10,
                    ),
                )
                result = _build_result(root)

                findings = WebExposureAnalyzer().run(ctx, result)

            self.assertEqual(findings, [])

    def test_yaml_fallback_parser_parses_web_exposure_lists_and_component_php_presence_flag(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            config_path = Path(tmp_dir) / "scanner.yml"
            config_path.write_text(
                "\n".join(
                    [
                        "analyzers:",
                        "  enabled:",
                        "    - analyzers.engines.web_exposure:WebExposureAnalyzer",
                        "  web_exposure:",
                        "    timeout_seconds: 5",
                        "    max_compare_bytes: 65536",
                        "    follow_redirects: false",
                        "    schemes:",
                        "      - http",
                        "      - https",
                        "    max_examples: 10",
                        "    cms:",
                        "      moodle:",
                        "        enabled: true",
                        "        emit_component_php_presence_findings: false",
                        "        default_paths:",
                        "          - .env",
                        "          - backup.zip",
                    ]
                ),
                encoding="utf-8",
            )

            config = _load_config_yaml_fallback(config_path)

            self.assertEqual(
                config["analyzers"]["enabled"],
                ["analyzers.engines.web_exposure:WebExposureAnalyzer"],
            )
            self.assertEqual(config["analyzers"]["web_exposure"]["schemes"], ["http", "https"])
            self.assertEqual(
                config["analyzers"]["web_exposure"]["cms"]["moodle"]["default_paths"],
                [".env", "backup.zip"],
            )
            self.assertEqual(
                config["analyzers"]["web_exposure"]["cms"]["moodle"]["emit_component_php_presence_findings"],
                "false",
            )


if __name__ == "__main__":
    unittest.main()
