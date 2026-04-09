from typing import List

from core.context import ScanContext
from inventory.cms.base import Instance, Component


class MoodleModule:
    """CMS-модуль Moodle (адаптер для движка сканирования).

    Движок ожидает от CMS-модуля минимальный интерфейс:
    - `name` — ключ модуля (например "moodle"), используется как ключ в `Result.cms_data`
    - `discover(ctx)` — возвращает список `Instance` (найденные установки CMS)
    - `inventory(instance)` — возвращает список `Component` (плагины/компоненты для инстанса)
    """

    name = "moodle"

    def discover(self, ctx: ScanContext) -> List[Instance]:
        """Ищет установки Moodle внутри `ctx.root`."""
        # Локальный импорт, чтобы модуль подгружался только если он включён в конфиге.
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
            instances.append(
                Instance(
                    cms_name=self.name,
                    root_path=str(root) if root else "",
                    components=[],
                    version=version,
                )
            )

        return instances

    def inventory(self, instance: Instance) -> List[Component]:
        """Собирает плагины/компоненты для конкретной установки Moodle."""
        # Локальный импорт по той же причине: модуль может быть отключён в конфиге.
        from inventory.cms.moodle.plugins import MoodlePluginInventory

        try:
            raw = MoodlePluginInventory.inventory(instance.root_path)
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
