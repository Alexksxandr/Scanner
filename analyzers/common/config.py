"""Общие reader-функции для analyzer config с безопасными default-значениями."""

from __future__ import annotations

from typing import Any, Mapping

from core.context import ScanContext


def _as_dict(value: Any) -> dict[str, Any]:
    """Возвращает dict-значение или пустой fallback-словарь."""

    return value if isinstance(value, dict) else {}


def get_analyzer_config(ctx: ScanContext, analyzer_key: str) -> dict[str, Any]:
    """Возвращает engine-level секцию конфига без вложенных CMS override-ов."""

    analyzers_cfg = _as_dict(_as_dict(ctx.config).get("analyzers"))
    analyzer_cfg = _as_dict(analyzers_cfg.get(analyzer_key))
    return {key: value for key, value in analyzer_cfg.items() if key != "cms"}


def get_analyzer_cms_config(ctx: ScanContext, analyzer_key: str, cms_name: str) -> dict[str, Any]:
    """Возвращает CMS-specific подсекцию analyzer-а для указанной CMS."""

    analyzers_cfg = _as_dict(_as_dict(ctx.config).get("analyzers"))
    analyzer_cfg = _as_dict(analyzers_cfg.get(analyzer_key))
    cms_cfg = _as_dict(analyzer_cfg.get("cms"))
    return _as_dict(cms_cfg.get(str(cms_name or "").strip().lower()))


def get_bool(config: Mapping[str, Any], key: str, default: bool) -> bool:
    """Безопасно читает bool-like значение из конфига."""

    raw = config.get(key, default)
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return bool(raw)
    if isinstance(raw, str):
        value = raw.strip().lower()
        if value in {"1", "true", "yes", "on"}:
            return True
        if value in {"0", "false", "no", "off"}:
            return False
    return default


def get_int(config: Mapping[str, Any], key: str, default: int, *, min_value: int | None = None) -> int:
    """Читает целочисленное значение с опциональной проверкой минимального порога."""

    try:
        value = int(config.get(key, default))
    except Exception:
        return default
    if min_value is not None and value < min_value:
        return default
    return value


def get_float(
    config: Mapping[str, Any],
    key: str,
    default: float,
    *,
    min_value: float | None = None,
) -> float:
    """Читает float-значение с опциональной проверкой минимального порога."""

    try:
        value = float(config.get(key, default))
    except Exception:
        return default
    if min_value is not None and value < min_value:
        return default
    return value


def get_list(config: Mapping[str, Any], key: str, default: list[Any] | None = None) -> list[Any]:
    """Читает list-значение и при ошибке возвращает копию default-списка."""

    raw = config.get(key, default if default is not None else [])
    if isinstance(raw, list):
        return list(raw)
    return list(default or [])


def is_cms_extension_enabled(ctx: ScanContext, analyzer_key: str, cms_name: str) -> bool:
    """Проверяет, включён ли ``analyzers.<engine>.cms.<cms>.enabled``."""

    cms_cfg = get_analyzer_cms_config(ctx, analyzer_key, cms_name)
    return get_bool(cms_cfg, "enabled", False)


__all__ = [
    "get_analyzer_cms_config",
    "get_analyzer_config",
    "get_bool",
    "get_float",
    "get_int",
    "get_list",
    "is_cms_extension_enabled",
]
