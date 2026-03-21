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


def _parse_inline_yaml_list(value: str) -> list[str] | None:
    value = value.strip()
    if not (value.startswith("[") and value.endswith("]")):
        return None

    inner = value[1:-1].strip()
    if not inner:
        return []

    items: list[str] = []
    for part in inner.split(","):
        item = part.strip().strip("'\"")
        if item:
            items.append(item)
    return items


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

    Поддерживает ограниченный поднабор YAML, который нам нужен сейчас:
    - cms.enabled: список строк `module:ClassName`
    - analyzers.enabled: список строк `module:ClassName`
    - analyzers.suspicious_files.*: scalar-поля и exclude_directories
    - analyzers.file_permissions.*: scalar-поля и exclude_directories
    """
    cms_enabled: list[str] = []
    analyzers_enabled: list[str] = []
    suspicious_files_cfg: Dict[str, Any] = {}
    file_permissions_cfg: Dict[str, Any] = {}

    section: str | None = None
    current_list: str | None = None
    current_subsection: str | None = None
    current_subsection_list: str | None = None

    try:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            # Срезаем комментарии и пустые строки.
            line = raw.split("#", 1)[0].rstrip("\r\n")
            if not line.strip():
                continue

            indent = len(line) - len(line.lstrip(" "))
            content = line.strip()

            if indent == 0:
                if content.startswith("cms:"):
                    section = "cms"
                elif content.startswith("analyzers:"):
                    section = "analyzers"
                else:
                    section = None
                current_list = None
                current_subsection = None
                current_subsection_list = None
                continue

            if indent == 2:
                current_list = None
                current_subsection = None
                current_subsection_list = None

            if section and content.startswith("enabled:"):
                current_list = "enabled"
                continue

            if section == "analyzers" and indent == 2 and content.startswith("suspicious_files:"):
                current_subsection = "suspicious_files"
                current_subsection_list = None
                continue
            if section == "analyzers" and indent == 2 and content.startswith("file_permissions:"):
                current_subsection = "file_permissions"
                current_subsection_list = None
                continue

            if current_list == "enabled" and content.startswith("- "):
                item = content[2:].strip()
                if item:
                    if section == "cms":
                        cms_enabled.append(item)
                    elif section == "analyzers":
                        analyzers_enabled.append(item)
                continue

            if section == "analyzers" and current_subsection in {"suspicious_files", "file_permissions"} and indent == 4:
                subsection_cfg = suspicious_files_cfg if current_subsection == "suspicious_files" else file_permissions_cfg
                if content.endswith(":"):
                    key = content[:-1].strip()
                    if key == "exclude_directories":
                        current_subsection_list = key
                        subsection_cfg.setdefault(key, [])
                    else:
                        current_subsection_list = None
                    continue

                if ":" not in content:
                    continue
                key, value = content.split(":", 1)
                key = key.strip()
                value = value.strip()
                if key and value:
                    if key == "exclude_directories":
                        parsed_list = _parse_inline_yaml_list(value)
                        subsection_cfg[key] = parsed_list if parsed_list is not None else value
                    else:
                        subsection_cfg[key] = value
                current_subsection_list = None
                continue

            if (
                section == "analyzers"
                and current_subsection in {"suspicious_files", "file_permissions"}
                and current_subsection_list == "exclude_directories"
                and indent >= 6
                and content.startswith("- ")
            ):
                item = content[2:].strip()
                if item:
                    subsection_cfg = suspicious_files_cfg if current_subsection == "suspicious_files" else file_permissions_cfg
                    subsection_cfg.setdefault("exclude_directories", []).append(item)

        out: Dict[str, Any] = {}
        if cms_enabled:
            out.setdefault("cms", {})["enabled"] = cms_enabled
        if analyzers_enabled:
            out.setdefault("analyzers", {})["enabled"] = analyzers_enabled
        if suspicious_files_cfg:
            out.setdefault("analyzers", {})["suspicious_files"] = suspicious_files_cfg
        if file_permissions_cfg:
            out.setdefault("analyzers", {})["file_permissions"] = file_permissions_cfg
        return out
    except Exception as exc:
        logger.error(f"Fallback config parse failed for {path}: {exc}")
        return {}


__all__ = ["load_config_yaml"]
