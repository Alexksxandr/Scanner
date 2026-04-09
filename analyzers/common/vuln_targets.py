from __future__ import annotations

"""Adapter helpers для перехода из inventory-моделей в vuln-layer target."""

from typing import Optional

from core.models import Component, Instance
from core.vuln_contract import ProductRef, VulnerabilityTarget, core_product_ref


def _clean_required_text(value: object) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def vulnerability_target_from_component(
    instance: Instance,
    component: Component,
) -> Optional[VulnerabilityTarget]:
    """Строит vuln-layer target для установленного продукта-компонента."""

    cms_name = _clean_required_text(getattr(instance, "cms_name", None))
    component_name = _clean_required_text(getattr(component, "name", None))
    component_type = _clean_required_text(getattr(component, "type", None))
    installed_version = _clean_required_text(getattr(component, "version", None))
    instance_root = _clean_required_text(getattr(instance, "root_path", None))

    if None in (cms_name, component_name, component_type, installed_version, instance_root):
        return None

    return VulnerabilityTarget(
        product=ProductRef(
            cms_name=cms_name,
            component_name=component_name,
            component_type=component_type,
        ),
        installed_version=installed_version,
        instance_root=instance_root,
    )


def vulnerability_target_from_instance(instance: Instance) -> Optional[VulnerabilityTarget]:
    """Преобразует CMS instance в vuln-layer target для core-продукта.

    Для core CMS здесь намеренно используется `core_product_ref()`, чтобы не
    размножать ручную сборку `component_type="core"` / `component_name="core"`.
    """

    cms_name = _clean_required_text(getattr(instance, "cms_name", None))
    installed_version = _clean_required_text(getattr(instance, "version", None))
    instance_root = _clean_required_text(getattr(instance, "root_path", None))

    if None in (cms_name, installed_version, instance_root):
        return None

    return VulnerabilityTarget(
        product=core_product_ref(cms_name),
        installed_version=installed_version,
        instance_root=instance_root,
    )


__all__ = ["vulnerability_target_from_component", "vulnerability_target_from_instance"]
