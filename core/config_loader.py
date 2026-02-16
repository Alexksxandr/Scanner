"""Загрузка конфигурации сканера из YAML.

Сканер использует `config/scanner.yml` как конфигурационный файл. Этот модуль
содержит единую функцию загрузки, чтобы не дублировать логику в разных местах.

Поддержка:
- чтение через PyYAML (если установлен)
- упрощённый fallback-парсер без PyYAML (под текущий формат `cms.enabled`)
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict

logger = logging.getLogger("core.config_loader")


def load_config_yaml(path: Path) -> Dict[str, Any]:
    """Загружает YAML-конфиг (или возвращает {}).

    В норме используется PyYAML. Если PyYAML не установлен или чтение упало —
    возвращается best-effort результат, чтобы сканер мог продолжить работу.
    """
    if not path.exists():
        logger.info(f"Config file not found at {path}, using empty config")
        return {}

    try:
        import yaml  # type: ignore
    except Exception:
        return _load_config_yaml_fallback(path)

    try:
        with path.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except Exception as exc:
        logger.error(f"Failed to read config {path}: {exc}")
        return _load_config_yaml_fallback(path)


def _load_config_yaml_fallback(path: Path) -> Dict[str, Any]:
    """Очень упрощённый парсер конфига без PyYAML.

    Поддерживает только формат:
    cms:
      enabled:
        - some.package.module:ClassName
    """
    enabled: list[str] = []
    in_cms = False
    in_enabled = False

    try:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            # Срезаем комментарии и пустые строки.
            line = raw.split("#", 1)[0].rstrip("\r\n")
            if not line.strip():
                continue

            indent = len(line) - len(line.lstrip(" "))
            content = line.strip()

            if indent == 0:
                in_cms = content.startswith("cms:")
                in_enabled = False
                continue

            if in_cms and content.startswith("enabled:"):
                in_enabled = True
                continue

            if in_enabled and content.startswith("- "):
                item = content[2:].strip()
                if item:
                    enabled.append(item)

        return {"cms": {"enabled": enabled}} if enabled else {}
    except Exception as exc:
        logger.error(f"Fallback config parse failed for {path}: {exc}")
        return {}


__all__ = ["load_config_yaml"]

