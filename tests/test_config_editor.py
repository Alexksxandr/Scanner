from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from web.services.agent_registry import load_agents_from_text
from web.services.config_editor import (
    backup_config,
    validate_agents_config,
    validate_scanner_config,
    validate_yaml_config,
    write_text_config,
)


class ConfigEditorTests(TestCase):
    def test_scanner_config_validation_accepts_valid_yaml(self) -> None:
        result = validate_scanner_config(
            "\n".join(
                [
                    "cms:",
                    "  enabled: []",
                    "analyzers:",
                    "  enabled: []",
                    "  core_vulns:",
                    "    source_name: nvd",
                ]
            )
        )

        self.assertTrue(result.valid)
        self.assertEqual(result.errors, [])

    def test_scanner_config_validation_rejects_invalid_yaml_and_shape_errors(self) -> None:
        valid, errors = validate_yaml_config("cms: [")
        self.assertFalse(valid)
        self.assertIn("YAML parse error", errors[0])

        self.assertFalse(validate_scanner_config("- just-a-list").valid)
        self.assertIn("cms.enabled must be a list", validate_scanner_config("cms:\n  enabled: moodle").errors)
        self.assertIn("analyzers.enabled must be a list", validate_scanner_config("analyzers:\n  enabled: core").errors)
        self.assertIn(
            "analyzers.core_vulns must be an object",
            validate_scanner_config("analyzers:\n  enabled: []\n  core_vulns: true").errors,
        )

    def test_config_backup_is_created_before_write(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            config_path = Path(tmp_dir) / "scanner.yml"
            config_path.write_text("old: true\n", encoding="utf-8")

            backup_path = backup_config(config_path)
            write_text_config(config_path, "new: true\n")

            self.assertTrue(backup_path.exists())
            self.assertEqual(backup_path.read_text(encoding="utf-8"), "old: true\n")
            self.assertEqual(config_path.read_text(encoding="utf-8"), "new: true\n")

    def test_agents_config_validation_reuses_registry_rules(self) -> None:
        valid = validate_agents_config(
            "\n".join(
                [
                    "agents:",
                    "  - id: local",
                    "    name: Local Agent",
                    "    base_url: http://localhost:8001",
                    "    token_env: SCANNER_AGENT_LOCAL_TOKEN",
                ]
            )
        )
        self.assertTrue(valid.valid)

        duplicate = validate_agents_config(
            "\n".join(
                [
                    "agents:",
                    "  - id: local",
                    "    base_url: http://localhost:8001",
                    "  - id: local",
                    "    base_url: http://localhost:8002",
                ]
            )
        )
        self.assertFalse(duplicate.valid)
        self.assertIn("Duplicate scanner agent id: local", duplicate.errors)

        invalid_url = validate_agents_config("agents:\n  - id: broken\n    base_url: localhost:8001")
        self.assertFalse(invalid_url.valid)
        self.assertIn("valid HTTP URL", invalid_url.errors[0])

        missing_agents = validate_agents_config("not_agents: []")
        self.assertFalse(missing_agents.valid)
        self.assertIn("must contain an 'agents' list", missing_agents.errors[0])

    def test_agents_config_validation_warns_about_inline_and_conflicting_tokens(self) -> None:
        result = validate_agents_config(
            "\n".join(
                [
                    "agents:",
                    "  - id: dev",
                    "    name: Dev Agent",
                    "    base_url: http://localhost:8001",
                    "    token_env: SCANNER_AGENT_TOKEN",
                    "    token_file: /run/secrets/agent.token",
                    "    token: inline-secret",
                ]
            )
        )

        self.assertTrue(result.valid)
        self.assertTrue(any("multiple token sources" in warning for warning in result.warnings))
        self.assertTrue(any("inline token" in warning.lower() for warning in result.warnings))

    def test_agent_registry_loads_agents_from_text(self) -> None:
        agents = load_agents_from_text(
            "\n".join(
                [
                    "agents:",
                    "  - id: remote",
                    "    name: Remote Agent",
                    "    base_url: http://agent.example.test:8001/",
                ]
            )
        )

        self.assertEqual(len(agents), 1)
        self.assertEqual(agents[0].id, "remote")
        self.assertEqual(agents[0].base_url, "http://agent.example.test:8001")


if __name__ == "__main__":
    import unittest

    unittest.main()
