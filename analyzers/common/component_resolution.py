"""Helpers for binding filesystem paths to discovered components."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Any, Optional

from core.filesystem import is_container_path, join_target_path, normalize_container_path, relpath_target
from core.models import Component, Instance

from .path_utils import normalize_instance_root, normalize_relative_config_path, normalize_relative_path


def _normalize_component_root(component_path: Any, instance_root: str | Path) -> Optional[tuple[Any, str]]:
    if component_path is None or not str(component_path).strip():
        return None

    root_text = str(instance_root).strip()
    raw_value = str(component_path).strip()

    if is_container_path(root_text):
        if is_container_path(raw_value):
            component_root = normalize_container_path(raw_value)
            rel_path = normalize_relative_config_path(relpath_target(component_root, root_text) or "")
            if not rel_path:
                return None
            return component_root, rel_path

        rel_path = normalize_relative_config_path(raw_value)
        if not rel_path:
            return None

        component_root = join_target_path(root_text, *PurePosixPath(rel_path).parts)
        return component_root, rel_path

    raw_path = Path(raw_value).expanduser()
    root_path = instance_root if isinstance(instance_root, Path) else Path(str(instance_root)).expanduser()

    if raw_path.is_absolute():
        try:
            component_root = raw_path.resolve(strict=False)
        except Exception:
            component_root = raw_path
        rel_path = normalize_relative_config_path(normalize_relative_path(component_root, root_path) or "")
        if not rel_path:
            return None
        return component_root, rel_path

    rel_path = normalize_relative_config_path(raw_value)
    if not rel_path:
        return None

    component_root = root_path.joinpath(*PurePosixPath(rel_path).parts)
    return component_root, rel_path


def resolve_component_for_path(instance: Instance, target_path: str | Path) -> Optional[Component]:
    """Return the most specific component that contains target_path."""

    raw_instance_root = str(getattr(instance, "root_path", "") or "").strip()
    if not raw_instance_root:
        return None

    if is_container_path(raw_instance_root):
        instance_root: str | Path = raw_instance_root
        target_rel = relpath_target(target_path, raw_instance_root)
    else:
        instance_root_path = normalize_instance_root(raw_instance_root)
        if instance_root_path is None:
            return None

        target = Path(target_path).expanduser()
        if not target.is_absolute():
            target = instance_root_path / target
        try:
            target = target.resolve(strict=False)
        except Exception:
            pass

        target_rel = normalize_relative_path(target, instance_root_path)
        instance_root = instance_root_path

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
        if is_container_path(str(instance_root)):
            normalized = _normalize_component_root(component_path, str(instance_root))
            if normalized is not None:
                _component_root, component_rel = normalized
                normalized_path = component_rel
        else:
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
            if not candidate.is_absolute() and not is_container_path(raw_value):
                normalized_path = normalize_relative_config_path(raw_value)

    if normalized_path:
        payload["component_path"] = normalized_path

    return payload


__all__ = ["component_metadata_payload", "resolve_component_for_path"]
