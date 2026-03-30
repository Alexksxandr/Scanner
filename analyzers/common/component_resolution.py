"""Универсальные helper-функции привязки путей к найденным компонентам."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Any, Optional

from core.models import Component, Instance

from .path_utils import normalize_instance_root, normalize_relative_config_path, normalize_relative_path


def _normalize_component_root(component_path: Any, instance_root: Path) -> Optional[tuple[Path, str]]:
    """Нормализует корень компонента и путь компонента относительно instance root."""

    if component_path is None or not str(component_path).strip():
        return None

    raw_value = str(component_path).strip()
    raw_path = Path(raw_value).expanduser()

    if raw_path.is_absolute():
        try:
            component_root = raw_path.resolve(strict=False)
        except Exception:
            component_root = raw_path
        rel_path = normalize_relative_config_path(
            normalize_relative_path(component_root, instance_root) or ""
        )
        if not rel_path:
            return None
        return component_root, rel_path

    rel_path = normalize_relative_config_path(raw_value)
    if not rel_path:
        return None

    component_root = instance_root.joinpath(*PurePosixPath(rel_path).parts)
    return component_root, rel_path


def resolve_component_for_path(instance: Instance, target_path: str | Path) -> Optional[Component]:
    """Возвращает самый специфичный компонент, корень которого содержит ``target_path``."""

    instance_root = normalize_instance_root(getattr(instance, "root_path", None))
    if instance_root is None:
        return None

    target = Path(target_path).expanduser()
    if not target.is_absolute():
        target = instance_root / target
    try:
        target = target.resolve(strict=False)
    except Exception:
        pass

    target_rel = normalize_relative_path(target, instance_root)
    if target_rel is None:
        return None

    target_parts = PurePosixPath(target_rel).parts
    best_component: Optional[Component] = None
    best_depth = -1

    for component in getattr(instance, "components", []) or []:
        normalized = _normalize_component_root(getattr(component, "path", None), instance_root)
        if normalized is None:
            continue

        _component_root, component_rel = normalized
        component_parts = PurePosixPath(component_rel).parts
        if not component_parts:
            continue
        if target_parts[: len(component_parts)] != component_parts:
            continue
        if len(component_parts) <= best_depth:
            continue

        best_component = component
        best_depth = len(component_parts)

    return best_component


def component_metadata_payload(
    component: Optional[Component],
    *,
    instance_root: str | Path | None = None,
) -> dict[str, Any]:
    """Сериализует поля привязки к компоненту в metadata, удобные для findings."""

    if component is None:
        return {}

    payload: dict[str, Any] = {}

    if getattr(component, "name", None):
        payload["component_name"] = component.name
    if getattr(component, "type", None):
        payload["component_type"] = component.type
    if getattr(component, "classification", None):
        payload["component_classification"] = component.classification

    component_path = getattr(component, "path", None)
    normalized_path = ""
    if instance_root is not None:
        instance_root_path = normalize_instance_root(instance_root)
        if instance_root_path is not None:
            normalized = _normalize_component_root(component_path, instance_root_path)
            if normalized is not None:
                _component_root, component_rel = normalized
                normalized_path = component_rel
    if not normalized_path and instance_root is None and component_path is not None:
        raw_value = str(component_path).strip()
        if raw_value:
            candidate = Path(raw_value).expanduser()
            # Без instance_root сохраняем component_path только в относительном виде,
            # чтобы metadata не смешивала относительные и абсолютные пути.
            if not candidate.is_absolute():
                normalized_path = normalize_relative_config_path(raw_value)
    if normalized_path:
        payload["component_path"] = normalized_path

    return payload


__all__ = ["component_metadata_payload", "resolve_component_for_path"]
