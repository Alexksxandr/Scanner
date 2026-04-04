"""Helper-функции для обхода CMS-инстансов из результата сканирования."""

from __future__ import annotations

from typing import Iterable

from core.models import Instance, Result


def iter_instances(result: Result) -> Iterable[Instance]:
    """Возвращает все найденные CMS-инстансы из ``Result.cms_data``."""

    for instances in (result.cms_data or {}).values():
        if not instances:
            continue
        for inst in instances:
            yield inst


__all__ = ["iter_instances"]
