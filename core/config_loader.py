"""Config loader for scanner YAML."""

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
    """Load scanner YAML config or return an empty dict."""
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
    """Best-effort YAML fallback parser for the limited scanner config format."""
    cms_enabled: list[str] = []
    analyzers_enabled: list[str] = []
    analyzer_sections: Dict[str, set[str]] = {
        "suspicious_files": {"exclude_directories"},
        "file_permissions": {"exclude_directories"},
        "web_exposure": {"schemes", "default_paths"},
    }
    analyzer_cfgs: Dict[str, Dict[str, Any]] = {name: {} for name in analyzer_sections}

    section: str | None = None
    current_list: str | None = None
    current_subsection: str | None = None
    current_subsection_list: str | None = None

    try:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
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

            if section == "analyzers" and indent == 2:
                matched_subsection = None
                for subsection_name in analyzer_sections:
                    if content.startswith(f"{subsection_name}:"):
                        matched_subsection = subsection_name
                        break
                if matched_subsection:
                    current_subsection = matched_subsection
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

            if section == "analyzers" and current_subsection in analyzer_sections and indent == 4:
                subsection_cfg = analyzer_cfgs[current_subsection]
                list_keys = analyzer_sections[current_subsection]

                if content.endswith(":"):
                    key = content[:-1].strip()
                    if key in list_keys:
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
                    if key in list_keys:
                        parsed_list = _parse_inline_yaml_list(value)
                        subsection_cfg[key] = parsed_list if parsed_list is not None else value
                    else:
                        subsection_cfg[key] = value
                current_subsection_list = None
                continue

            if (
                section == "analyzers"
                and current_subsection in analyzer_sections
                and current_subsection_list in analyzer_sections.get(current_subsection, set())
                and indent >= 6
                and content.startswith("- ")
            ):
                item = content[2:].strip()
                if item:
                    subsection_cfg = analyzer_cfgs[current_subsection]
                    subsection_cfg.setdefault(current_subsection_list or "", []).append(item)

        out: Dict[str, Any] = {}
        if cms_enabled:
            out.setdefault("cms", {})["enabled"] = cms_enabled
        if analyzers_enabled:
            out.setdefault("analyzers", {})["enabled"] = analyzers_enabled

        for subsection_name, subsection_cfg in analyzer_cfgs.items():
            if subsection_cfg:
                out.setdefault("analyzers", {})[subsection_name] = subsection_cfg

        return out
    except Exception as exc:
        logger.error(f"Fallback config parse failed for {path}: {exc}")
        return {}


__all__ = ["load_config_yaml"]
