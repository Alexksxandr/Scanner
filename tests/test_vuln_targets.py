from __future__ import annotations

import unittest

from analyzers.common.vuln_targets import (
    vulnerability_target_from_component,
    vulnerability_target_from_instance,
)
from core.models import Component, Instance


class VulnTargetAdapterTests(unittest.TestCase):
    def test_vulnerability_target_from_instance_uses_canonical_core_product(self) -> None:
        instance = Instance(
            cms_name="moodle",
            root_path="/srv/moodle",
            version="4.5.1",
            components=[],
        )

        target = vulnerability_target_from_instance(instance)

        self.assertIsNotNone(target)
        assert target is not None
        self.assertEqual(
            target.to_json(),
            {
                "product": {
                    "cms_name": "moodle",
                    "component_name": "core",
                    "component_type": "core",
                },
                "installed_version": "4.5.1",
                "instance_root": "/srv/moodle",
            },
        )

    def test_vulnerability_target_from_instance_returns_none_when_instance_version_is_missing(self) -> None:
        instance = Instance(
            cms_name="moodle",
            root_path="/srv/moodle",
            version=None,
            components=[],
        )

        target = vulnerability_target_from_instance(instance)

        self.assertIsNone(target)

    def test_vulnerability_target_from_component_uses_required_inventory_fields(self) -> None:
        instance = Instance(cms_name="moodle", root_path="/srv/moodle")
        component = Component(
            type="mod",
            name="forum",
            version="2023042400",
            path="/srv/moodle/mod/forum",
        )

        target = vulnerability_target_from_component(instance, component)

        self.assertIsNotNone(target)
        assert target is not None
        self.assertEqual(
            target.to_json(),
            {
                "product": {
                    "cms_name": "moodle",
                    "component_name": "forum",
                    "component_type": "mod",
                },
                "installed_version": "2023042400",
                "instance_root": "/srv/moodle",
            },
        )

    def test_vulnerability_target_from_component_returns_none_when_inventory_is_incomplete(self) -> None:
        instance = Instance(cms_name="moodle", root_path="/srv/moodle")
        component = Component(
            type=None,
            name="forum",
            version="2023042400",
            path="/srv/moodle/mod/forum",
        )

        target = vulnerability_target_from_component(instance, component)

        self.assertIsNone(target)


if __name__ == "__main__":
    unittest.main()
