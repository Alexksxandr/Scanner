from __future__ import annotations

from typing import Any, Dict, List

from core.models import Component, Instance, Result, json_safe


def component_to_report_json(component: Component) -> Dict[str, Any]:
    return {
        "type": component.type,
        "name": component.name,
        "version": component.version,
        "path": json_safe(component.path),
        "requires": component.requires,
        "component": component.component,
        "maturity": component.maturity,
        "classification": component.classification,
    }


def _empty_grouped_components() -> Dict[str, List[Dict[str, Any]]]:
    return {
        "core": [],
        "additional": [],
        "unknown": [],
    }


def _classification_bucket(payload: Dict[str, Any]) -> str:
    classification = str(payload.get("classification") or "unknown").strip().lower()
    return classification if classification in {"core", "additional", "unknown"} else "unknown"


def group_components_by_classification(components: list[Component]) -> Dict[str, List[Dict[str, Any]]]:
    grouped = _empty_grouped_components()

    for component in components:
        payload = component_to_report_json(component)
        grouped[_classification_bucket(payload)].append(payload)

    return grouped


def build_components_summary(grouped: Dict[str, List[Dict[str, Any]]]) -> Dict[str, int]:
    core = len(grouped.get("core", []))
    additional = len(grouped.get("additional", []))
    unknown = len(grouped.get("unknown", []))
    return {
        "count_total": core + additional + unknown,
        "count_core": core,
        "count_additional": additional,
        "count_unknown": unknown,
    }


def instance_to_report_json(instance: Instance) -> Dict[str, Any]:
    components: List[Dict[str, Any]] = []
    grouped = _empty_grouped_components()

    for component in instance.components:
        payload = component_to_report_json(component)
        components.append(payload)
        grouped[_classification_bucket(payload)].append(payload)

    return {
        "cms_name": instance.cms_name,
        "root_path": str(instance.root_path),
        "components": components,
        "components_by_classification": grouped,
        "components_summary": build_components_summary(grouped),
    }


def build_json_report(result: Result) -> Dict[str, Any]:
    return {
        "status": result.status,
        "host": result.host,
        "root": result.root,
        "details": json_safe(result.details or {}),
        "cms_data": {
            key: [instance_to_report_json(instance) for instance in instances]
            for key, instances in (result.cms_data or {}).items()
        },
        "findings": [finding.to_json() for finding in (result.findings or [])],
    }


__all__ = [
    "build_components_summary",
    "build_json_report",
    "group_components_by_classification",
    "instance_to_report_json",
]
