from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, ClassVar, Dict, Optional


@dataclass
class ScannerError(Exception):
    """Базовый класс для ошибок сканера.

    Нужен, чтобы CLI мог ловить все "наши" ошибки одним `except ScannerError`.
    """

    message: str
    cause: Optional[BaseException] = None
    context: Dict[str, Any] = field(default_factory=dict)

    # Exit code по умолчанию (для непредвиденных случаев).
    exit_code: ClassVar[int] = 1

    def __str__(self) -> str:
        msg = self.message
        if self.context:
            msg = f"{msg} | context={self.context}"
        if self.cause is not None:
            msg = f"{msg} | cause={self.cause}"
        return msg


class InvalidRootError(ScannerError):
    """(exit 2) Ошибка директории --root."""

    exit_code = 2


class OutputWriteError(ScannerError):
    """(exit 3) Ошибка записи результата/отчёта."""

    exit_code = 3


class ScannerContractError(ScannerError):
    """(exit 4) Ошибка контракта/интерфейса сканера."""

    exit_code = 4


class ScannerRuntimeError(ScannerError):
    """(exit 5) Исключение внутри сканера (runtime)."""

    exit_code = 5


__all__ = [
    "ScannerError",
    "InvalidRootError",
    "OutputWriteError",
    "ScannerContractError",
    "ScannerRuntimeError",
]
