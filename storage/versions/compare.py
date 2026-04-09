from __future__ import annotations

"""Сравнение нормализованных версий и проверка advisory constraints."""

from core.vuln_contract import AffectedVersionRange, VersionConstraint

from .normalize import NormalizedVersion, normalize_version


def _coerce_version(value: str | NormalizedVersion) -> NormalizedVersion:
    if isinstance(value, NormalizedVersion):
        return value
    return normalize_version(value)


def _pad_parts(parts: tuple[int, ...], size: int) -> tuple[int, ...]:
    if len(parts) >= size:
        return parts
    return parts + (0,) * (size - len(parts))


def compare_versions(left: str | NormalizedVersion, right: str | NormalizedVersion) -> int:
    """Возвращает -1, 0 или 1 для отношений left < right, ==, > right."""

    left_version = _coerce_version(left)
    right_version = _coerce_version(right)

    width = max(len(left_version.parts), len(right_version.parts))
    left_parts = _pad_parts(left_version.parts, width)
    right_parts = _pad_parts(right_version.parts, width)

    if left_parts < right_parts:
        return -1
    if left_parts > right_parts:
        return 1
    return 0


def version_matches_constraint(
    version: str | NormalizedVersion,
    constraint: VersionConstraint,
) -> bool:
    """Проверяет, удовлетворяет ли версия одному VersionConstraint."""

    relation = compare_versions(version, constraint.version)

    if constraint.operator == "<":
        return relation < 0
    if constraint.operator == "<=":
        return relation <= 0
    if constraint.operator == ">":
        return relation > 0
    if constraint.operator == ">=":
        return relation >= 0
    if constraint.operator == "==":
        return relation == 0
    if constraint.operator == "!=":
        return relation != 0

    raise ValueError(f"Unsupported version operator: {constraint.operator!r}")


def version_matches_range(
    version: str | NormalizedVersion,
    affected_range: AffectedVersionRange,
) -> bool:
    """Проверяет, удовлетворяет ли версия conjunctive affected range."""

    return all(
        version_matches_constraint(version, constraint)
        for constraint in affected_range.constraints
    )


__all__ = ["compare_versions", "version_matches_constraint", "version_matches_range"]
