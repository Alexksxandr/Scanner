from __future__ import annotations

"""Внутренний контракт vuln-layer.

Модуль фиксирует только shape-ы данных для vulnerability pipeline без
привязки к конкретному advisory/CVE источнику и без adapter/builder логики.

Каноническое правило для core CMS:
- ядро CMS всегда представляется обычным ProductRef;
- `cms_name` задаёт платформу;
- `component_type="core"` означает ядро CMS;
- `component_name="core"` фиксирует каноническое имя продукта внутри этого типа.

Policy использования version constraints:
- источники advisory должны приводить диапазоны к атомарным `VersionConstraint`;
- в контракт не попадают свободные range-строки вроде `>=1.0,<2.0 || 3.x`;
- конъюнкция/дизъюнкция выражается через `AffectedVersionRange` и список ranges.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Literal, Optional, Protocol

from core.models import SEVERITIES, json_safe

VersionOperator = Literal["<", "<=", ">", ">=", "==", "!="]
VERSION_OPERATORS: tuple[str, ...] = ("<", "<=", ">", ">=", "==", "!=")
CORE_COMPONENT_TYPE = "core"
CORE_COMPONENT_NAME = "core"


def _clean_required_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _normalize_product_key_part(value: str) -> str:
    return value.strip().lower()


def _normalize_record_severity(value: Any) -> tuple[str, Optional[str], bool]:
    """Нормализует advisory severity к канону проекта.

    Policy:
    - `None` трактуется как отсутствие значения и даёт дефолт `medium`;
    - пустая строка/whitespace считается невалидным значением;
    - неизвестные значения приводятся к `medium` и сохраняются в metadata как raw.
    """

    if value is None:
        return "medium", None, False

    raw = value if isinstance(value, str) else str(value)
    normalized = raw.strip().lower().strip("!.,;: ")
    if not normalized:
        return "medium", raw, True

    aliases = {
        "informational": "info",
        "information": "info",
        "i": "info",
        "minor": "low",
        "moderate": "medium",
        "med": "medium",
        "mid": "medium",
        "important": "high",
        "severe": "critical",
    }
    normalized = aliases.get(normalized, normalized)

    if normalized in SEVERITIES:
        return normalized, raw, False

    return "medium", raw, True

@dataclass(frozen=True)
class ProductRef:
    """Каноническая идентичность продукта внутри vuln-layer.

    Для ядра CMS используется тот же ProductRef, что и для обычных продуктов,
    но в канонической форме:
    - `component_type="core"`
    - `component_name="core"`

    Семантически это product-level поля. Имена `component_*` оставлены как
    стабильный текущий wire-contract между inventory и vuln-layer.
    """

    cms_name: str
    component_name: str
    component_type: str

    def __post_init__(self) -> None:
        cms_name = _clean_required_text(self.cms_name)
        component_name = _clean_required_text(self.component_name)
        component_type = _clean_required_text(self.component_type)

        if cms_name is None:
            raise ValueError("ProductRef.cms_name is required")
        if component_name is None:
            raise ValueError("ProductRef.component_name is required")
        if component_type is None:
            raise ValueError("ProductRef.component_type is required")

        object.__setattr__(self, "cms_name", cms_name)
        object.__setattr__(self, "component_name", component_name)
        object.__setattr__(self, "component_type", component_type)

    @property
    def key(self) -> tuple[str, str, str]:
        return (
            _normalize_product_key_part(self.cms_name),
            _normalize_product_key_part(self.component_type),
            _normalize_product_key_part(self.component_name),
        )

    @property
    def product_name(self) -> str:
        """Product-level alias for `component_name`."""

        return self.component_name

    @property
    def product_type(self) -> str:
        """Product-level alias for `component_type`."""

        return self.component_type

    def to_json(self) -> Dict[str, str]:
        return {
            "cms_name": self.cms_name,
            "component_name": self.component_name,
            "component_type": self.component_type,
        }


@dataclass(frozen=True)
class VulnerabilityTarget:
    """Вход в vuln-layer для одного установленного продукта."""

    product: ProductRef
    installed_version: str
    instance_root: str

    def __post_init__(self) -> None:
        installed_version = _clean_required_text(self.installed_version)
        instance_root = _clean_required_text(self.instance_root)

        if installed_version is None:
            raise ValueError("VulnerabilityTarget.installed_version is required")
        if instance_root is None:
            raise ValueError("VulnerabilityTarget.instance_root is required")

        object.__setattr__(self, "installed_version", installed_version)
        object.__setattr__(self, "instance_root", instance_root)

    def to_json(self) -> Dict[str, Any]:
        return {
            "product": self.product.to_json(),
            "installed_version": self.installed_version,
            "instance_root": self.instance_root,
        }


@dataclass(frozen=True)
class VersionConstraint:
    """Одна атомарная проверка версии, например `< 4.3.3` или `>= 1.2.0`.

    Источники advisory обязаны нормализовать свои форматы именно к таким
    атомарным ограничениям.
    """

    operator: VersionOperator
    version: str

    def __post_init__(self) -> None:
        if self.operator not in VERSION_OPERATORS:
            raise ValueError(f"Unsupported version operator: {self.operator!r}")

        version = _clean_required_text(self.version)
        if version is None:
            raise ValueError("VersionConstraint.version is required")

        object.__setattr__(self, "version", version)

    def to_json(self) -> Dict[str, str]:
        return {
            "operator": self.operator,
            "version": self.version,
        }


@dataclass(frozen=True)
class AffectedVersionRange:
    """Конъюнкция version constraints.

    Один range считается совпавшим, когда все constraints внутри него истинны.
    Advisory считается совпавшим, когда совпал хотя бы один range из record.
    """

    constraints: tuple[VersionConstraint, ...]

    def __post_init__(self) -> None:
        constraints = tuple(self.constraints or ())
        if not constraints:
            raise ValueError("AffectedVersionRange.constraints must not be empty")
        object.__setattr__(self, "constraints", constraints)

    def to_json(self) -> Dict[str, Any]:
        return {
            "constraints": [constraint.to_json() for constraint in self.constraints],
        }


@dataclass(frozen=True)
class VulnerabilityRecord:
    """Нормализованная advisory-запись для одного продукта."""

    advisory_id: str
    product: ProductRef
    affected_ranges: tuple[AffectedVersionRange, ...]
    summary: Optional[str] = None
    severity: str = "medium"
    source: str = "unknown"
    aliases: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        advisory_id = _clean_required_text(self.advisory_id)
        affected_ranges = tuple(self.affected_ranges or ())
        source = _clean_required_text(self.source) or "unknown"

        if advisory_id is None:
            raise ValueError("VulnerabilityRecord.advisory_id is required")
        if not affected_ranges:
            raise ValueError("VulnerabilityRecord.affected_ranges must not be empty")

        summary = _clean_required_text(self.summary)
        aliases = tuple(item for item in (_clean_required_text(value) for value in self.aliases or ()) if item)
        references = tuple(item for item in (_clean_required_text(value) for value in self.references or ()) if item)
        metadata = dict(self.metadata or {})
        severity, severity_raw, severity_invalid = _normalize_record_severity(self.severity)
        if severity_invalid or (severity_raw is not None and severity_raw != severity):
            metadata.setdefault("severity_raw", severity_raw)
            if severity_invalid:
                metadata.setdefault("severity_invalid", True)

        object.__setattr__(self, "advisory_id", advisory_id)
        object.__setattr__(self, "severity", severity)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "affected_ranges", affected_ranges)
        object.__setattr__(self, "summary", summary)
        object.__setattr__(self, "aliases", aliases)
        object.__setattr__(self, "references", references)
        object.__setattr__(self, "metadata", metadata)

    def to_json(self) -> Dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "product": self.product.to_json(),
            "affected_ranges": [item.to_json() for item in self.affected_ranges],
            "summary": self.summary,
            "severity": self.severity,
            "source": self.source,
            "aliases": list(self.aliases),
            "references": list(self.references),
            "metadata": json_safe(self.metadata or {}),
        }


@dataclass(frozen=True)
class VulnerabilityMatch:
    """Результат успешного сравнения installed version с advisory record."""

    target: VulnerabilityTarget
    record: VulnerabilityRecord
    matched_ranges: tuple[AffectedVersionRange, ...]

    def __post_init__(self) -> None:
        matched_ranges = tuple(self.matched_ranges or ())
        if not matched_ranges:
            raise ValueError("VulnerabilityMatch.matched_ranges must not be empty")
        object.__setattr__(self, "matched_ranges", matched_ranges)

    def to_json(self) -> Dict[str, Any]:
        return {
            "target": self.target.to_json(),
            "record": self.record.to_json(),
            "matched_ranges": [item.to_json() for item in self.matched_ranges],
        }


class AdvisorySource(Protocol):
    """Абстракция внешнего источника advisory/CVE данных."""

    def lookup(self, product: ProductRef) -> list[VulnerabilityRecord]:
        """Возвращает advisory records уже в нашем внутреннем контракте."""


def product_matches(left: ProductRef, right: ProductRef) -> bool:
    """Сравнивает продукты по канонической внутренней идентичности."""
    return left.key == right.key


def core_product_ref(cms_name: str) -> ProductRef:
    """Возвращает каноническое представление core-продукта CMS.

    Этот helper является sanctioned способом собирать ProductRef для core CMS.
    Adapter-ы не должны собирать `core/core` вручную.
    """

    return ProductRef(
        cms_name=cms_name,
        component_type=CORE_COMPONENT_TYPE,
        component_name=CORE_COMPONENT_NAME,
    )


__all__ = [
    "AdvisorySource",
    "AffectedVersionRange",
    "CORE_COMPONENT_NAME",
    "CORE_COMPONENT_TYPE",
    "ProductRef",
    "VERSION_OPERATORS",
    "VersionConstraint",
    "VersionOperator",
    "VulnerabilityMatch",
    "VulnerabilityRecord",
    "VulnerabilityTarget",
    "core_product_ref",
    "product_matches",
]
