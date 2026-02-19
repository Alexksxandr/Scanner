from __future__ import annotations

from abc import abstractmethod
from typing import List, Protocol

from core.context import ScanContext
from core.models import Finding, Result


class Analyzer(Protocol):
    """Базовый интерфейс analyzer-а.

    Analyzer читает `ctx` и уже собранный `result` (особенно `result.cms_data`) и
    возвращает список `Finding`.

    Важно: analyzer не должен менять `result.cms_data`, только создавать findings.
    """

    @abstractmethod
    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
        """Выполняет анализ и возвращает находки."""


__all__ = ["Analyzer"]
