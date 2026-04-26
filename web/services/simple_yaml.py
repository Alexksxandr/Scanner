from __future__ import annotations

from typing import Any


class SimpleYAMLError(ValueError):
    pass


def loads(text: str) -> Any:
    tokens = _tokenize(text)
    if not tokens:
        return None
    parsed, index = _parse_block(tokens, 0, tokens[0][0])
    if index < len(tokens):
        line_no = tokens[index][2]
        raise SimpleYAMLError(f"unexpected content at line {line_no}")
    return parsed


def _tokenize(text: str) -> list[tuple[int, str, int]]:
    tokens: list[tuple[int, str, int]] = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if "\t" in line[: len(line) - len(line.lstrip())]:
            raise SimpleYAMLError(f"tabs are not supported at line {line_no}")
        indent = len(line) - len(line.lstrip(" "))
        tokens.append((indent, line.strip(), line_no))
    return tokens


def _parse_block(tokens: list[tuple[int, str, int]], index: int, indent: int) -> tuple[Any, int]:
    if index >= len(tokens):
        return {}, index
    current_indent, content, _line_no = tokens[index]
    if current_indent != indent:
        raise SimpleYAMLError(f"unexpected indentation at line {tokens[index][2]}")
    if content.startswith("- "):
        return _parse_list(tokens, index, indent)
    return _parse_mapping(tokens, index, indent)


def _parse_mapping(tokens: list[tuple[int, str, int]], index: int, indent: int) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while index < len(tokens):
        current_indent, content, line_no = tokens[index]
        if current_indent < indent:
            break
        if current_indent != indent:
            raise SimpleYAMLError(f"unexpected indentation at line {line_no}")
        if content.startswith("- "):
            break

        key, raw_value = _split_pair(content, line_no)
        if raw_value:
            mapping[key] = _parse_scalar(raw_value, line_no)
            index += 1
            continue

        if index + 1 < len(tokens) and tokens[index + 1][0] > current_indent:
            mapping[key], index = _parse_block(tokens, index + 1, tokens[index + 1][0])
        else:
            mapping[key] = {}
            index += 1

    return mapping, index


def _parse_list(tokens: list[tuple[int, str, int]], index: int, indent: int) -> tuple[list[Any], int]:
    items: list[Any] = []
    while index < len(tokens):
        current_indent, content, line_no = tokens[index]
        if current_indent < indent:
            break
        if current_indent != indent or not content.startswith("- "):
            break

        raw_item = content[2:].strip()
        if not raw_item:
            if index + 1 < len(tokens) and tokens[index + 1][0] > current_indent:
                item, index = _parse_block(tokens, index + 1, tokens[index + 1][0])
            else:
                item = ""
                index += 1
            items.append(item)
            continue

        if _looks_like_mapping_pair(raw_item):
            item, index = _parse_inline_mapping_item(tokens, index, indent, raw_item, line_no)
            items.append(item)
            continue

        items.append(_parse_scalar(raw_item, line_no))
        index += 1

    return items, index


def _parse_inline_mapping_item(
    tokens: list[tuple[int, str, int]],
    index: int,
    list_indent: int,
    raw_item: str,
    line_no: int,
) -> tuple[dict[str, Any], int]:
    item: dict[str, Any] = {}
    key, raw_value = _split_pair(raw_item, line_no)
    item[key] = _parse_scalar(raw_value, line_no) if raw_value else {}
    index += 1

    while index < len(tokens):
        current_indent, content, current_line = tokens[index]
        if current_indent <= list_indent:
            break
        if content.startswith("- "):
            break
        if not _looks_like_mapping_pair(content) and ":" not in content:
            raise SimpleYAMLError(f"expected ':' at line {current_line}")

        child_indent = current_indent
        child_mapping, index = _parse_mapping(tokens, index, child_indent)
        item.update(child_mapping)

    return item, index


def _looks_like_mapping_pair(value: str) -> bool:
    if ":" not in value:
        return False
    _key, raw_value = value.split(":", 1)
    return raw_value == "" or raw_value.startswith(" ")


def _split_pair(value: str, line_no: int) -> tuple[str, str]:
    if ":" not in value:
        raise SimpleYAMLError(f"expected ':' at line {line_no}")
    key, raw_value = value.split(":", 1)
    key = key.strip()
    if not key:
        raise SimpleYAMLError(f"empty key at line {line_no}")
    return key, raw_value.strip()


def _parse_scalar(value: str, line_no: int) -> Any:
    value = value.strip()
    if value.startswith("["):
        if not value.endswith("]"):
            raise SimpleYAMLError(f"expected closing ']' at line {line_no}")
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_strip_quotes(part.strip()) for part in inner.split(",") if part.strip()]
    if value.startswith("{") and not value.endswith("}"):
        raise SimpleYAMLError(f"expected closing '}}' at line {line_no}")

    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "none", "~"}:
        return None
    return _strip_quotes(value)


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


__all__ = ["SimpleYAMLError", "loads"]
