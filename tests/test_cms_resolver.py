from __future__ import annotations

import unittest
from unittest.mock import patch

from analyzers.cms.resolver import resolve_cms_rules


def _module_not_found(name: str) -> ModuleNotFoundError:
    exc = ModuleNotFoundError(f"No module named '{name}'")
    exc.name = name
    return exc


class CmsResolverTests(unittest.TestCase):
    def test_returns_none_when_target_module_is_missing(self) -> None:
        with patch(
            "analyzers.cms.resolver.importlib.import_module",
            side_effect=_module_not_found("analyzers.cms.drupal.web_exposure"),
        ):
            self.assertIsNone(resolve_cms_rules("drupal", "web_exposure"))

    def test_returns_none_when_parent_package_is_missing(self) -> None:
        with patch(
            "analyzers.cms.resolver.importlib.import_module",
            side_effect=_module_not_found("analyzers.cms.drupal"),
        ):
            self.assertIsNone(resolve_cms_rules("drupal", "web_exposure"))

    def test_logs_warning_for_missing_nested_dependency(self) -> None:
        with patch(
            "analyzers.cms.resolver.importlib.import_module",
            side_effect=_module_not_found("missing_dependency"),
        ):
            with self.assertLogs("analyzers.cms.resolver", level="WARNING") as logs:
                self.assertIsNone(resolve_cms_rules("moodle", "web_exposure"))

        self.assertTrue(any("missing_dependency" in entry for entry in logs.output))


if __name__ == "__main__":
    unittest.main()
