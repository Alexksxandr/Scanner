from __future__ import annotations

"""Сопоставление vuln-layer target с нормализованными advisory records."""

from core.vuln_contract import (
    VulnerabilityMatch,
    VulnerabilityRecord,
    VulnerabilityTarget,
    product_matches,
)
from storage.versions import version_matches_range


def record_matches_target_product(
    target: VulnerabilityTarget,
    record: VulnerabilityRecord,
) -> bool:
    """Проверяет, относится ли advisory record к тому же продукту, что и target."""

    return product_matches(target.product, record.product)


def filter_records_for_target_product(
    target: VulnerabilityTarget,
    records: list[VulnerabilityRecord],
) -> list[VulnerabilityRecord]:
    """Возвращает только advisory records, относящиеся к продукту target."""

    return [record for record in records if record_matches_target_product(target, record)]


def match_target_against_record(
    target: VulnerabilityTarget,
    record: VulnerabilityRecord,
) -> VulnerabilityMatch | None:
    """Проверяет, матчится ли один advisory record к одному target."""

    if not record_matches_target_product(target, record):
        return None

    matched_ranges = [
        affected_range
        for affected_range in record.affected_ranges
        if version_matches_range(target.installed_version, affected_range)
    ]
    if not matched_ranges:
        return None

    return VulnerabilityMatch(
        target=target,
        record=record,
        matched_ranges=tuple(matched_ranges),
    )


def match_target_against_records(
    target: VulnerabilityTarget,
    records: list[VulnerabilityRecord],
) -> list[VulnerabilityMatch]:
    """Проверяет один target против списка advisory records, сохраняя порядок."""

    matches: list[VulnerabilityMatch] = []

    for record in records:
        match = match_target_against_record(target, record)
        if match is not None:
            matches.append(match)

    return matches


__all__ = [
    "filter_records_for_target_product",
    "match_target_against_record",
    "match_target_against_records",
    "record_matches_target_product",
]
