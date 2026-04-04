"""Resolver загрузки CMS-specific extension-модулей для analyzer engines."""

from __future__ import annotations

import importlib
import logging
from types import ModuleType
from typing import Optional

logger = logging.getLogger("analyzers.cms.resolver")


def _is_missing_target_module(module_path: str, missing_name: str | None) -> bool:
    """Возвращает ``True``, если отсутствует сам target module или один из его родителей."""

    if not missing_name:
        return False
    return missing_name == module_path or module_path.startswith(f"{missing_name}.")


def resolve_cms_rules(cms_name: str, analyzer_name: str) -> Optional[ModuleType]:
    """Импортирует и возвращает CMS rules module для analyzer-а или ``None``."""

    cms_key = str(cms_name or "").strip().lower()
    analyzer_key = str(analyzer_name or "").strip().lower()
    if not cms_key or not analyzer_key:
        return None

    module_path = f"analyzers.cms.{cms_key}.{analyzer_key}"
    try:
        return importlib.import_module(module_path)
    except ModuleNotFoundError as exc:
        if _is_missing_target_module(module_path, getattr(exc, "name", None)):
            return None
        logger.warning(
            "Failed to load CMS rules module %s due to missing dependency %r",
            module_path,
            getattr(exc, "name", None),
        )
        return None
    except Exception as exc:
        logger.warning(f"Failed to load CMS rules module {module_path}: {type(exc).__name__}: {exc}")
        return None


__all__ = ["resolve_cms_rules"]
