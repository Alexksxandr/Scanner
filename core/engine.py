import logging
from typing import Any, Dict, List

from core.context import ScanContext
from core.models import Result
from inventory.cms.base import Instance
from discovery import cms_registry

logger = logging.getLogger("core.engine")


class Scanner:
    """Основная реализация сканера.

    Сканер:
    - берёт список CMS-модулей из `discovery.cms_registry`
    - для каждого модуля запускает `discover()` (поиск инстансов CMS)
    - затем для каждого найденного инстанса запускает `inventory()` (сбор компонентов/плагинов)
    - складывает результат в `Result.cms_data` (и, для совместимости, в `Result.moodle`)
    """

    def run(self, ctx: ScanContext) -> Result:
        logger.info(f"Scanner started for host={ctx.host} root={ctx.root}")

        result = Result(status="ok", host=ctx.host, root=str(ctx.root), details={})

        try:
            # Получаем список доступных CMS-модулей и запускаем discover/inventory
            modules = cms_registry.get_cms_modules(ctx)
            total_plugins = 0
            cms_map: Dict[str, List[Dict]] = {}

            for mod in modules:
                module_key = mod.name

                try:
                    instances: List[Instance] = mod.discover(ctx)
                except Exception as e:
                    logger.info(f"Module {module_key} discover failed: {e}")
                    instances = []

                module_inventory: List[Dict] = []
                for inst in instances:
                    try:
                        plugins = mod.inventory(inst)
                        # Сохраняем унифицированные Component-объекты в Instance
                        inst.components = plugins
                        p_count = len(plugins) if plugins else 0
                        total_plugins += p_count
                        logger.info(f"Found {p_count} component(s) in {inst.root_path} for {module_key}")
                    except Exception as e:
                        logger.info(f"Failed to inventory components for {getattr(inst, 'root_path', None)}: {e}")
                    module_inventory.append(inst.to_dict())

                cms_map[module_key] = module_inventory

            # Универсальная структура результата: `cms_data`; поле `moodle` оставляем для совместимости
            result.cms_data = cms_map
            if "moodle" in cms_map:
                result.moodle = {"moodle": cms_map.get("moodle", [])}

            if cms_map:
                tot_instances = sum(len(v) for v in cms_map.values())
                logger.info(f"Discovery found {tot_instances} instances across {len(cms_map)} modules")
                logger.info(f"Total components discovered: {total_plugins}")
            else:
                logger.info("Discovery found no instances")
        except Exception as e:
            logger.error(f"CMS discovery failed: {e}")
            result.status = "error"
            result.details = {"error": str(e)}

        return result
