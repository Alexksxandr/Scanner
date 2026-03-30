"""Resolver загрузки CMS-specific extension-модулей для analyzer engines."""

from __future__ import annotations

import importlib
import logging
from types import ModuleType
from typing import Optional

logger = logging.getLogger("analyzers.cms.resolver")


def resolve_cms_rules(cms_name: str, analyzer_name: str) -> Optional[ModuleType]:
    """Импортирует и возвращает CMS rules module для analyzer-а или ``None``."""

    cms_key = str(cms_name or "").strip().lower()
    analyzer_key = str(analyzer_name or "").strip().lower()
    if not cms_key or not analyzer_key:
        return None

    module_path = f"analyzers.cms.{cms_key}.{analyzer_key}"
    try:
        return importlib.import_module(module_path)
    except ModuleNotFoundError:
        return None
    except Exception as exc:
        logger.info(f"Failed to load CMS rules module {module_path}: {type(exc).__name__}: {exc}")
        return None


__all__ = ["resolve_cms_rules"]
