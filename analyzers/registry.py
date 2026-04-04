from __future__ import annotations

import importlib
import logging
from typing import Any, List, Optional

from analyzers.base import Analyzer
from core.context import ScanContext

logger = logging.getLogger("analyzers.registry")


def _parse_spec(spec: Any) -> Optional[tuple[str, str]]:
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


def get_analyzers(ctx: ScanContext) -> List[Analyzer]:
    """Загружает analyzer-ы, включённые в конфиге.

    Ожидаемый формат:
    analyzers:
      enabled:
        - some.module:AnalyzerClass
    """
    enabled = ctx.config.get("analyzers", {}).get("enabled", []) if isinstance(ctx.config, dict) else []

    if enabled is None:
        return []

    if not isinstance(enabled, list):
        logger.warning("Invalid config: analyzers.enabled must be a list of 'module:ClassName' strings")
        return []

    analyzers: List[Analyzer] = []
    for raw_spec in enabled:
        parsed = _parse_spec(raw_spec)
        if not parsed:
            logger.warning(f"Invalid analyzers.enabled entry (expected 'some.module:ClassName'): {raw_spec!r}")
            continue

        module_path, class_name = parsed
        spec = f"{module_path}:{class_name}"

        try:
            module = importlib.import_module(module_path)
        except Exception as exc:
            logger.warning(f"Failed to import analyzer module '{module_path}' for {spec}: {exc}")
            continue

        cls = getattr(module, class_name, None)
        if cls is None:
            logger.warning(f"Analyzer class '{class_name}' not found in module '{module_path}' ({spec})")
            continue

        try:
            obj = cls()
        except Exception as exc:
            logger.warning(f"Failed to instantiate analyzer {spec}: {exc}")
            continue

        run = getattr(obj, "run", None)
        if not callable(run):
            logger.warning(f"Analyzer {spec} has no callable run(ctx, result) method")
            continue

        analyzers.append(obj)

    return analyzers


__all__ = ["get_analyzers"]

