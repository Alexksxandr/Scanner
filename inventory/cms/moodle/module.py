from __future__ import annotations

from typing import List

from core.context import ScanContext
from inventory.cms.base import Component, Instance


class MoodleModule:
    """Moodle CMS adapter for discovery and component inventory."""

    name = "moodle"

    def __init__(self) -> None:
        self._ctx: ScanContext | None = None

    def discover(self, ctx: ScanContext) -> List[Instance]:
        self._ctx = ctx

        from inventory.cms.moodle.discovery import MoodleDiscovery

        data = MoodleDiscovery.run(ctx)
        instances: List[Instance] = []
        moodle_list = []
        if isinstance(data, dict):
            moodle_list = data.get(self.name, [])
        elif isinstance(data, list):
            moodle_list = data

        for inst in moodle_list:
            root = inst.get("root") if isinstance(inst, dict) else getattr(inst, "root", None)
            version = inst.get("version") if isinstance(inst, dict) else getattr(inst, "version", None)
            metadata = {}
            if isinstance(inst, dict):
                wwwroot = inst.get("wwwroot")
                if wwwroot:
                    metadata["wwwroot"] = wwwroot
            instances.append(
                Instance(
                    cms_name=self.name,
                    root_path=str(root) if root else "",
                    components=[],
                    version=version,
                    metadata=metadata,
                )
            )

        return instances

    def inventory(self, instance: Instance) -> List[Component]:
        from inventory.cms.moodle.plugins import MoodlePluginInventory

        try:
            raw = MoodlePluginInventory.inventory(instance.root_path, ctx=self._ctx)
        except Exception:
            raw = []

        comps: List[Component] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            comp = Component(
                type=item.get("type"),
                name=item.get("name"),
                version=item.get("version"),
                path=item.get("path"),
                requires=item.get("requires"),
                component=item.get("component"),
                maturity=item.get("maturity"),
                classification=item.get("classification"),
                release=item.get("release"),
            )
            comps.append(comp)

        return comps


__all__ = ["MoodleModule"]
