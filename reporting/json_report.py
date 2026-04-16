from __future__ import annotations

"""Преобразование Result/Instance/Component/Finding в контракт итогового JSON-отчёта.

Модуль отвечает только за reporting-слой:
- не изменяет доменные модели;
- не выполняет discovery/analyzer-логику;
- собирает JSON-safe структуру с удобными агрегатами для аналитики.
"""

import re
from typing import Any, Dict, List

from core.models import Component, Finding, Instance, Result, json_safe


def component_to_report_json(component: Component) -> Dict[str, Any]:
    """Сериализует Component в JSON-friendly словарь для отчёта."""
    payload = {
        "type": component.type,
        "name": component.name,
        "version": component.version,
        "path": json_safe(component.path),
        "requires": component.requires,
        "component": component.component,
        "maturity": component.maturity,
        "classification": component.classification,
    }
    if component.release is not None:
        payload["release"] = component.release
    return payload


def _empty_grouped_components() -> Dict[str, List[Dict[str, Any]]]:
    """Возвращает пустую заготовку для группировки компонентов по classification."""
    return {
        "core": [],
        "additional": [],
        "unknown": [],
    }


def _classification_bucket(payload: Dict[str, Any]) -> str:
    """Нормализует classification к одному из поддерживаемых bucket-ов."""
    classification = str(payload.get("classification") or "unknown").strip().lower()
    return classification if classification in {"core", "additional", "unknown"} else "unknown"


def group_components_by_classification(components: list[Component]) -> Dict[str, List[Dict[str, Any]]]:
    """Группирует компоненты по classification, сохраняя полный payload каждого компонента."""
    grouped = _empty_grouped_components()

    for component in components:
        payload = component_to_report_json(component)
        grouped[_classification_bucket(payload)].append(payload)

    return grouped


def build_components_summary(grouped: Dict[str, List[Dict[str, Any]]]) -> Dict[str, int]:
    """Строит краткую сводку по уже сгруппированным компонентам."""
    core = len(grouped.get("core", []))
    additional = len(grouped.get("additional", []))
    unknown = len(grouped.get("unknown", []))
    return {
        "count_total": core + additional + unknown,
        "count_core": core,
        "count_additional": additional,
        "count_unknown": unknown,
    }


def _empty_findings_summary() -> Dict[str, Any]:
    """Возвращает стабильную пустую форму findings_summary."""
    return {
        "count_total": 0,
        "by_severity": {},
        "by_kind": {},
        "by_rule": {},
        "by_instance": {},
    }


def _increment_counter(bucket: Dict[str, int], key: str) -> None:
    """Увеличивает счётчик по ключу в обычном dict без использования Counter."""
    bucket[key] = bucket.get(key, 0) + 1


def _finding_metadata(finding: Finding) -> Dict[str, Any]:
    """Безопасно возвращает metadata finding-а как dict."""
    metadata = getattr(finding, "metadata", {}) or {}
    return metadata if isinstance(metadata, dict) else {}


def _summary_key(value: Any, default: str = "<unknown>", *, lower: bool = False) -> str:
    """Нормализует ключ summary: trim, optional lower, fallback на default."""
    key = str(value).strip() if value is not None else ""
    if lower:
        key = key.lower()
    return key or default


def _is_summary_finding(finding: Finding) -> bool:
    """Определяет analyzer-summary finding, который нужно исключить из общего summary."""
    metadata = _finding_metadata(finding)
    finding_id = _summary_key(getattr(finding, "id", ""), lower=True)
    return metadata.get("is_summary") is True or finding_id.endswith("-summary")


def _finding_rule_key(finding: Finding) -> str:
    """Возвращает ключ rule для агрегации с fallback на finding.id."""
    metadata = _finding_metadata(finding)
    rule = _summary_key(metadata.get("rule", ""), lower=False)
    if rule != "<unknown>":
        return rule
    return _summary_key(getattr(finding, "id", ""), lower=False)


_CVE_RULE_RE = re.compile(r"^CVE-\d{4}-\d+$")


def _summary_rule_bucket(finding: Finding) -> str:
    """Возвращает bucket rule для findings_summary.

    CVE-идентификаторы агрегируются под единым ключом `CVE`, чтобы summary не
    разрастался на десятки однотипных ключей по одной записи на каждую CVE.
    """

    rule_key = _finding_rule_key(finding)
    if _CVE_RULE_RE.fullmatch(rule_key):
        return "CVE"
    return rule_key


def build_findings_summary(findings: list[Finding]) -> Dict[str, Any]:
    """Агрегирует обычные findings в компактную сводку для JSON-отчёта.

    В summary не включаются summary-findings analyzer-ов, чтобы агрегаты не
    считали уже агрегированные элементы повторно.
    """
    summary = _empty_findings_summary()

    for finding in findings or []:
        if _is_summary_finding(finding):
            continue

        summary["count_total"] += 1
        _increment_counter(summary["by_severity"], _summary_key(getattr(finding, "severity", None), lower=True))
        _increment_counter(summary["by_kind"], _summary_key(getattr(finding, "kind", None), lower=True))
        _increment_counter(summary["by_rule"], _summary_rule_bucket(finding))
        _increment_counter(summary["by_instance"], _summary_key(getattr(finding, "instance_root", None)))

    return summary


def instance_to_report_json(instance: Instance) -> Dict[str, Any]:
    """Собирает JSON-блок CMS instance с компонентами по classification и их сводкой."""
    grouped = group_components_by_classification(instance.components)

    return {
        "cms_name": instance.cms_name,
        "root_path": str(instance.root_path),
        "version": instance.version,
        "metadata": json_safe(getattr(instance, "metadata", {}) or {}),
        "components_by_classification": grouped,
        "components_summary": build_components_summary(grouped),
    }


def build_json_report(result: Result) -> Dict[str, Any]:
    """Строит финальную JSON-safe структуру отчёта из scanner Result."""
    findings = result.findings or []
    return {
        "status": result.status,
        "host": result.host,
        "root": result.root,
        "details": json_safe(result.details or {}),
        "target_mode": getattr(result, "target_mode", "local"),
        "target_metadata": json_safe(getattr(result, "target_metadata", {}) or {}),
        "cms_data": {
            key: [instance_to_report_json(instance) for instance in instances]
            for key, instances in (result.cms_data or {}).items()
        },
        "findings": [finding.to_json() for finding in findings],
        "findings_summary": build_findings_summary(findings),
    }


__all__ = [
    "build_components_summary",
    "build_findings_summary",
    "build_json_report",
    "group_components_by_classification",
    "instance_to_report_json",
]
