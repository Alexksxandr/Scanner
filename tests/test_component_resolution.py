from __future__ import annotations

import unittest
from pathlib import Path

from analyzers.common.component_resolution import component_metadata_payload
from core.models import Component


class ComponentResolutionTests(unittest.TestCase):
    def test_component_metadata_payload_keeps_relative_path_without_instance_root(self) -> None:
        component = Component(
            type="mod",
            name="forum",
            version="1.0",
            path="./mod/forum",
        )

        payload = component_metadata_payload(component)

        self.assertEqual(payload["component_path"], "mod/forum")

    def test_component_metadata_payload_omits_absolute_path_without_instance_root(self) -> None:
        absolute_component_path = (Path.cwd() / "srv" / "moodle" / "mod" / "forum").resolve()
        component = Component(
            type="mod",
            name="forum",
            version="1.0",
            path=str(absolute_component_path),
        )

        payload = component_metadata_payload(component)

        self.assertNotIn("component_path", payload)


if __name__ == "__main__":
    unittest.main()
