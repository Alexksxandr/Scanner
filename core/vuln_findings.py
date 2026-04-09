from __future__ import annotations

"""Преобразование результатов vuln matching в универсальные scanner findings."""

import re
from typing import Any, Dict

from core.models import Finding, json_safe
from core.vuln_contract import (
    CORE_COMPONENT_NAME,
    CORE_COMPONENT_TYPE,
    ProductRef,
    VulnerabilityMatch,
)


def _finding_token(value: str) -> str:
    token = re.sub(r"[^A-Za-z0-9]+", "-", value.strip()).strip("-").upper()
    return token or "UNKNOWN"


def _product_display_name(product: ProductRef) -> str:
    if product.product_type == CORE_COMPONENT_TYPE and product.product_name == CORE_COMPONENT_NAME:
        return "core"
    return f"{product.product_type}/{product.product_name}"


def finding_from_vulnerability_match(match: VulnerabilityMatch) -> Finding:
    """Преобразует внутренний successful match в итоговый Finding."""

    product = match.target.product
    advisory = match.record
    message = (
        f"{_product_display_name(product)} "
        f"{match.target.installed_version} is affected by {advisory.advisory_id}"
    )
    if advisory.summary:
        message = f"{message}: {advisory.summary}"

    metadata: Dict[str, Any] = {
        "rule": advisory.advisory_id,
        "cms_name": product.cms_name,
        "component_name": product.product_name,
        "component_type": product.product_type,
        "installed_version": match.target.installed_version,
        "instance_root": match.target.instance_root,
        "advisory_id": advisory.advisory_id,
        "advisory_source": advisory.source,
        "advisory_aliases": list(advisory.aliases),
        "matched_ranges": [item.to_json() for item in match.matched_ranges],
    }
    if advisory.metadata:
        metadata["advisory_metadata"] = json_safe(advisory.metadata)

    evidence: Dict[str, Any] = {}
    if advisory.summary:
        evidence["summary"] = advisory.summary
    if advisory.references:
        evidence["references"] = list(advisory.references)

    return Finding(
        id=f"{_finding_token(product.cms_name)}-VULN-{_finding_token(advisory.advisory_id)}",
        kind="vuln",
        message=message,
        severity=advisory.severity,
        instance_root=match.target.instance_root,
        component_name=product.product_name,
        metadata=metadata,
        evidence=evidence,
    )


__all__ = ["finding_from_vulnerability_match"]
