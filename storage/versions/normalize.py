from __future__ import annotations

"""Общая нормализация версий для advisory matching."""

from dataclasses import dataclass, field
import re
from typing import Any

_VERSION_PATTERN = re.compile(r"\d+(?:\.\d+)*")


def _trim_trailing_zero_parts(parts: tuple[int, ...]) -> tuple[int, ...]:
    normalized = list(parts)
    while len(normalized) > 1 and normalized[-1] == 0:
        normalized.pop()
    return tuple(normalized)


@dataclass(frozen=True)
class NormalizedVersion:
    """Минимальный внутренний контракт нормализованной версии.

    - `raw`: исходная строка версии
    - `parts`: канонические числовые сегменты для сравнения
    - `canonical`: строковое представление этих сегментов
    """

    raw: str
    parts: tuple[int, ...]
    canonical: str = field(init=False)

    def __post_init__(self) -> None:
        raw = str(self.raw).strip()
        if not raw:
            raise ValueError("NormalizedVersion.raw must be a non-empty string")

        parts = tuple(int(part) for part in self.parts or ())
        if not parts:
            raise ValueError("NormalizedVersion.parts must not be empty")

        parts = _trim_trailing_zero_parts(parts)

        object.__setattr__(self, "raw", raw)
        object.__setattr__(self, "parts", parts)
        object.__setattr__(self, "canonical", ".".join(str(part) for part in parts))

    def __str__(self) -> str:
        return self.canonical

    def to_json(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "canonical": self.canonical,
            "parts": list(self.parts),
        }


def normalize_version(raw: Any) -> NormalizedVersion:
    """Приводит произвольную version string к канонической внутренней форме.

    Нормализация берёт первую числовую dotted-последовательность и игнорирует
    build metadata/суффиксы вроде `+` или `(Build: ...)`.
    """

    if raw is None:
        raise ValueError("Version value is required")

    text = str(raw).strip()
    if not text:
        raise ValueError("Version value must not be empty")

    match = _VERSION_PATTERN.search(text)
    if match is None:
        raise ValueError(f"Could not extract version parts from: {text!r}")

    parts = tuple(int(part) for part in match.group(0).split("."))
    return NormalizedVersion(raw=text, parts=parts)


__all__ = ["NormalizedVersion", "normalize_version"]
