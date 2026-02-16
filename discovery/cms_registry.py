"""Реестр CMS-модулей (плагинов) для движка сканирования.

Движок (`core.engine.Scanner`) не должен знать про конкретные CMS. Он получает
список модулей из этого реестра.
Какие модули включены, задаётся в `scanner.yml`:

cms:
  enabled:
    - some.package.module:ClassName
"""

from __future__ import annotations

import importlib
import logging
from typing import Any, Iterable, List, Optional, Sequence

from core.context import ScanContext
from inventory.cms.base import CMSInventoryInterface
from inventory.cms.moodle.module import MoodleModule

logger = logging.getLogger("discovery.cms_registry")

# Дефолтный список модулей, если `cms.enabled` отсутствует или оказался невалидным.
DEFAULT_ENABLED: Sequence[str] = ("inventory.cms.moodle.module:MoodleModule",)


def _parse_spec(spec: Any) -> Optional[tuple[str, str]]:
    """Разбирает строку вида `some.module:ClassName`."""
    if not isinstance(spec, str):
        return None
    if ":" not in spec:
        return None
    module_path, class_name = spec.split(":", 1)
    module_path = module_path.strip()
    class_name = class_name.strip()
    if not module_path or not class_name:
        return None
    return module_path, class_name


def _validate_module_obj(obj: Any, spec: str) -> bool:
    """Защита от "сломали конфиг": проверяем минимальный интерфейс модуля."""
    if not hasattr(obj, "name"):
        logger.error(f"CMS module {spec} is missing required attribute 'name'")
        return False
    if not hasattr(obj, "discover") or not callable(getattr(obj, "discover")):
        logger.error(f"CMS module {spec} is missing required method discover(ctx)")
        return False
    if not hasattr(obj, "inventory") or not callable(getattr(obj, "inventory")):
        logger.error(f"CMS module {spec} is missing required method inventory(instance)")
        return False
    return True


def _load_enabled(enabled: Iterable[Any]) -> List[CMSInventoryInterface]:
    """Загружает и инстанцирует CMS-модули из списка спецификаций."""
    loaded: List[CMSInventoryInterface] = []

    for raw_spec in enabled:
        parsed = _parse_spec(raw_spec)
        if not parsed:
            logger.error(f"Invalid cms.enabled entry (expected 'some.module:ClassName'): {raw_spec!r}")
            continue

        module_path, class_name = parsed
        spec = f"{module_path}:{class_name}"

        try:
            module = importlib.import_module(module_path)
        except Exception as exc:
            logger.error(f"Failed to import module '{module_path}' for {spec}: {exc}")
            continue

        cls = getattr(module, class_name, None)
        if cls is None:
            logger.error(f"Class '{class_name}' not found in module '{module_path}' ({spec})")
            continue

        try:
            obj = cls()
        except Exception as exc:
            logger.error(f"Failed to instantiate {spec}: {exc}")
            continue

        if not _validate_module_obj(obj, spec):
            continue

        loaded.append(obj)

    return loaded


def get_cms_modules(ctx: ScanContext) -> List[CMSInventoryInterface]:
    """Возвращает список CMS-модулей, включённых в конфиге.

    Реестр не читает YAML напрямую: конфиг уже загружен на уровне CLI и лежит в
    `ctx.config`. Это убирает дублирование логики парсинга.
    """
    enabled = ctx.config.get("cms", {}).get("enabled") if isinstance(ctx.config, dict) else None

    if not enabled:
        modules = _load_enabled(DEFAULT_ENABLED)
        return modules or [MoodleModule()]

    if not isinstance(enabled, list):
        logger.error("Invalid config: cms.enabled must be a list of 'module:ClassName' strings")
        modules = _load_enabled(DEFAULT_ENABLED)
        return modules or [MoodleModule()]

    modules = _load_enabled(enabled)
    if not modules:
        logger.error("No CMS modules loaded from config; falling back to defaults")
        modules = _load_enabled(DEFAULT_ENABLED)
        return modules or [MoodleModule()]

    return modules


__all__ = ["get_cms_modules"]
