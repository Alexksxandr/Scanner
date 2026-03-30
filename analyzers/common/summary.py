"""Компактные helper-функции для summary, общие для analyzer engines."""

from __future__ import annotations

from collections import Counter
from typing import Any, Mapping, MutableSequence, Sequence


def compact_example(source: Mapping[str, Any], keys: Sequence[str]) -> dict[str, str]:
    """Выбирает небольшой набор полей из mapping и приводит их к строкам."""

    return {key: str(source.get(key, "")) for key in keys}


def append_limited(examples: MutableSequence[Any], item: Any, limit: int) -> None:
    """Добавляет пример, пока не достигнут настроенный лимит."""

    if len(examples) < limit:
        examples.append(item)


def counter_to_dict(counter: Counter[str], limit: int | None = None) -> dict[str, int]:
    """Преобразует ``Counter`` в обычный dict, при необходимости обрезая до top-N."""

    items = counter.most_common(limit) if limit is not None else counter.most_common()
    return dict(items)


__all__ = ["append_limited", "compact_example", "counter_to_dict"]
