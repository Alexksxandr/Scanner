from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from core.models import Component, Result

from .findings import is_summary_finding

_CLASSIFICATION_ORDER: tuple[str, ...] = ("core", "additional", "unknown")


def build_instances_view(result: Result, *, preview_limit: int = 12) -> dict[str, Any]:
    findings = list(getattr(result, "findings", None) or [])
    regular_counts_by_instance: Counter[str] = Counter()
    summary_counts_by_instance: Counter[str] = Counter()

    for finding in findings:
        instance_root = str(getattr(finding, "instance_root", "") or "").strip() or "<unknown>"
        if is_summary_finding(finding):
            summary_counts_by_instance[instance_root] += 1
        else:
            regular_counts_by_instance[instance_root] += 1

    items = []
    cms_data = getattr(result, "cms_data", None) or {}
    for cms_name, instances in cms_data.items():
        for instance in instances or []:
            components = sorted(
                list(getattr(instance, "components", None) or []),
                key=_component_sort_key,
            )
            classification_counts = Counter(
                _normalize_classification(getattr(component, "classification", None)) for component in components
            )
            component_type_counts = Counter(
                str(getattr(component, "type", "") or "").strip() or "<unknown>" for component in components
            )

            root_path = str(getattr(instance, "root_path", "") or "")
            items.append(
                {
                    "cms_name": str(getattr(instance, "cms_name", cms_name) or cms_name),
                    "root_path": root_path,
                    "version": str(getattr(instance, "version", "") or "").strip() or None,
                    "wwwroot": _optional_text(getattr(instance, "wwwroot", None)),
                    "component_count": len(components),
                    "regular_findings_count": int(regular_counts_by_instance.get(root_path, 0)),
                    "summary_findings_count": int(summary_counts_by_instance.get(root_path, 0)),
                    "classification_counts": [
                        {
                            "key": key,
                            "label": key.title(),
                            "count": int(classification_counts.get(key, 0)),
                        }
                        for key in _CLASSIFICATION_ORDER
                        if classification_counts.get(key, 0)
                    ],
                    "component_type_counts": [
                        {"key": key, "label": key, "count": count}
                        for key, count in sorted(
                            component_type_counts.items(),
                            key=lambda item: (-item[1], item[0]),
                        )
                    ],
                    "components_preview": [_component_to_view_model(component) for component in components[:preview_limit]],
                    "components_all": [_component_to_view_model(component) for component in components],
                    "has_component_overflow": len(components) > preview_limit,
                    "hidden_component_count": max(len(components) - preview_limit, 0),
                }
            )

    items.sort(key=lambda item: (item["cms_name"], item["root_path"]))
    return {"total_instances": len(items), "items": items}


def _component_sort_key(component: Component) -> tuple[int, str, str, str]:
    classification = _normalize_classification(getattr(component, "classification", None))
    try:
        classification_rank = _CLASSIFICATION_ORDER.index(classification)
    except ValueError:
        classification_rank = len(_CLASSIFICATION_ORDER)

    return (
        classification_rank,
        str(getattr(component, "type", "") or ""),
        str(getattr(component, "component", "") or ""),
        str(getattr(component, "name", "") or ""),
    )


def _normalize_classification(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if text in _CLASSIFICATION_ORDER else "unknown"


def _component_to_view_model(component: Component) -> dict[str, str]:
    component_name = str(getattr(component, "component", None) or "").strip()
    if not component_name:
        component_type = str(getattr(component, "type", None) or "").strip()
        component_short_name = str(getattr(component, "name", None) or "").strip()
        if component_type and component_short_name:
            component_name = f"{component_type}_{component_short_name}"
        else:
            component_name = component_short_name or "<unknown>"

    return {
        "name": component_name,
        "type": str(getattr(component, "type", None) or "").strip() or "unknown",
        "version": str(getattr(component, "version", None) or "").strip() or "unknown",
        "classification": _normalize_classification(getattr(component, "classification", None)),
        "path": _component_path(getattr(component, "path", None)),
    }


def _component_path(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, Path):
        return str(value)
    return str(value).strip()


def _optional_text(value: Any) -> str | None:
    text = str(value or "").strip()
    return text or None


__all__ = ["build_instances_view"]
