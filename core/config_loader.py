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


def _parse_scalar_yaml_value(value: str) -> Any:
    parsed_list = _parse_inline_yaml_list(value)
    if parsed_list is not None:
        return parsed_list
    return value.strip().strip("'\"")


def _tokenize_yaml_lines(path: Path) -> list[tuple[int, str]]:
    tokens: list[tuple[int, str]] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].rstrip("\r\n")
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        tokens.append((indent, line.strip()))
    return tokens


def _parse_yaml_list(tokens: list[tuple[int, str]], index: int, indent: int) -> tuple[list[Any], int]:
    items: list[Any] = []

    while index < len(tokens):
        current_indent, content = tokens[index]
        if current_indent < indent:
            break
        if current_indent != indent or not content.startswith("- "):
            break

        value = content[2:].strip()
        if not value:
            if index + 1 < len(tokens) and tokens[index + 1][0] > current_indent:
                child, index = _parse_yaml_block(tokens, index + 1, tokens[index + 1][0])
                items.append(child)
            else:
                items.append("")
                index += 1
            continue

        items.append(_parse_scalar_yaml_value(value))
        index += 1

    return items, index


def _parse_yaml_mapping(tokens: list[tuple[int, str]], index: int, indent: int) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}

    while index < len(tokens):
        current_indent, content = tokens[index]
        if current_indent < indent:
            break
        if current_indent != indent or content.startswith("- "):
            break

        if content.endswith(":"):
            key = content[:-1].strip()
            if index + 1 < len(tokens) and tokens[index + 1][0] > current_indent:
                child, index = _parse_yaml_block(tokens, index + 1, tokens[index + 1][0])
                mapping[key] = child
            else:
                mapping[key] = {}
                index += 1
            continue

        if ":" not in content:
            index += 1
            continue

        key, value = content.split(":", 1)
        mapping[key.strip()] = _parse_scalar_yaml_value(value)
        index += 1

    return mapping, index


def _parse_yaml_block(tokens: list[tuple[int, str]], index: int, indent: int) -> tuple[Any, int]:
    if index >= len(tokens):
        return {}, index
    _current_indent, content = tokens[index]
    if content.startswith("- "):
        return _parse_yaml_list(tokens, index, indent)
    return _parse_yaml_mapping(tokens, index, indent)


def _load_config_yaml_fallback(path: Path) -> Dict[str, Any]:
    """Best-effort YAML fallback parser for the scanner config subset."""
    try:
        tokens = _tokenize_yaml_lines(path)
        if not tokens:
            return {}
        parsed, _next_index = _parse_yaml_mapping(tokens, 0, 0)
        return parsed
    except Exception as exc:
        logger.error(f"Fallback config parse failed for {path}: {exc}")
        return {}


__all__ = ["load_config_yaml"]
