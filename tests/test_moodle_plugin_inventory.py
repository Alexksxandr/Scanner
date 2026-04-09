from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from inventory.cms.moodle.plugins import MoodlePluginInventory


class MoodlePluginInventoryTests(unittest.TestCase):
    def test_parse_version_file_extracts_human_readable_release(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            version_path = Path(tmp_dir) / "version.php"
            version_path.write_text(
                "<?php\n"
                "$plugin->component = 'plagiarism_advacheck';\n"
                "$plugin->version = 2025021818;\n"
                "$plugin->requires = 2010042803;\n"
                "$plugin->maturity = MATURITY_STABLE;\n"
                "$plugin->release = '3.3.1';\n",
                encoding="utf-8",
            )

            parsed = MoodlePluginInventory._parse_version_file(version_path)

        self.assertEqual(parsed["component"], "plagiarism_advacheck")
        self.assertEqual(parsed["version"], "2025021818")
        self.assertEqual(parsed["requires"], "2010042803")
        self.assertEqual(parsed["maturity"], "MATURITY_STABLE")
        self.assertEqual(parsed["release"], "3.3.1")

    def test_parse_version_file_returns_none_for_missing_release(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            version_path = Path(tmp_dir) / "version.php"
            version_path.write_text(
                "<?php\n"
                "$plugin->component = 'local_customcert';\n"
                "$plugin->version = 2024010100;\n",
                encoding="utf-8",
            )

            parsed = MoodlePluginInventory._parse_version_file(version_path)

        self.assertIsNone(parsed["release"])


if __name__ == "__main__":
    unittest.main()
