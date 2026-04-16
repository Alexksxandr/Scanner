from __future__ import annotations

from dataclasses import dataclass, field
import logging
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

logger = logging.getLogger("core.models")


@dataclass
class Component:
    """Компонент/плагин, найденный у конкретной CMS-инсталляции.

    Соглашения по полям:
    - `name` — ключ компонента. Для Moodle рекомендуется frankenstyle, например:
      `mod_quiz`, `block_html`, `local_myplugin`.
    - `type` — семейство/тип компонента. Рекомендуемые значения (строкой):
      `mod`, `local`, `block`, `theme`, `auth`, `tool`, `report`, `enrol`,
      `qtype`, `editor`, `format`, `filter`, `repository` и т.п.
      (Набор не жёстко фиксирован в коде, но договорённость важна для аналитики.)
    """

    type: Optional[str]
    name: Optional[str]
    version: Optional[str]
    # Контракт: inventory должен передавать абсолютный путь к директории компонента.
    # Путь до компонента (если известен). Может быть строкой или Path — сериализация безопасна.
    path: Optional[Any]
    # Дополнительные атрибуты компонента, которые важны для аналитики и не должны теряться
    # при переходе из inventory-слоя в итоговый Result.
    requires: Optional[str] = None
    component: Optional[str] = None
    maturity: Optional[str] = None
    classification: Optional[str] = None
    release: Optional[str] = None

    def to_json(self) -> Dict[str, Any]:
        payload = {
            "type": self.type,
            "name": self.name,
            "version": self.version,
            "path": json_safe(self.path),
            "requires": self.requires,
            "component": self.component,
            "maturity": self.maturity,
            "classification": self.classification,
        }
        if self.release is not None:
            payload["release"] = self.release
        return payload


@dataclass
class Instance:
    """Найденная инсталляция CMS (например, конкретная установка Moodle).

    Соглашение: используем `root_path` (а не `root`) везде в кодовой базе.
    `version` — версия core CMS, если discovery-слой смог её определить.
    """

    cms_name: str
    root_path: str
    components: List[Component] = field(default_factory=list)
    version: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> Dict[str, Any]:
        return {
            "cms_name": self.cms_name,
            "root_path": str(self.root_path),
            "components": [c.to_json() for c in self.components],
            "version": self.version,
            "metadata": json_safe(self.metadata or {}),
        }


@dataclass
class Finding:
    """Универсальная находка сканера (для отчётов/алертов/аналитики)."""

    # Стабильный идентификатор правила/детектора (unique), чтобы можно было:
    # - группировать/фильтровать находки
    # - настраивать подавления/исключения
    # - строить метрики по одному и тому же правилу
    id: str

    # Категория находки (уровень "что это вообще такое"):
    # - vuln / misconfig / suspicious / web_exposure / error / info
    kind: str
    message: str
    # Severity нормализуется в __post_init__ (см. _normalize_severity()).
    # Допустимые значения: info, low, medium, high, critical
    severity: str = "info"

    # Стабильные поля привязки, чтобы analyzers/репорты не гадали, к чему относится Finding.
    instance_root: str = ""
    component_name: Optional[str] = None

    # Свободные поля для analyzer-ов. Часто сюда попадают "грязные" типы — сериализация защищена.
    metadata: Dict[str, Any] = field(default_factory=dict)
    evidence: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._validate_id()
        self._normalize_kind()

        normalized, raw, invalid = _normalize_severity(self.severity)
        if invalid or (raw is not None and raw != normalized):
            self.metadata.setdefault("severity_raw", raw)
            if invalid:
                self.metadata.setdefault("severity_invalid", True)
        self.severity = normalized

    def _validate_id(self) -> None:
        """Мягкая валидация Finding.id.

        Не нормализует автоматически и не бросает исключений.
        Если формат выглядит подозрительно — фиксирует проблему в metadata и логирует warning.
        """
        raw = self.id

        if not isinstance(raw, str) or not raw.strip():
            self.metadata.setdefault("id_raw", json_safe(raw))
            self.metadata.setdefault("id_invalid", True)
            logger.warning(f"Finding.id is invalid (must be non-empty string): {raw!r}")
            return

        # Единый стиль rule-id: UPPER-KEBAB, например MOODLE-SUSPICIOUS-BACKUP-CONFIG
        upper_style = re.fullmatch(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+", raw) is not None

        if not upper_style:
            self.metadata.setdefault("id_raw", raw)
            self.metadata.setdefault("id_invalid", True)
            self.metadata.setdefault("id_expected_format", "UPPER-KEBAB (e.g. MOODLE-SUSPICIOUS-BACKUP-CONFIG)")
            logger.warning(f"Finding.id has unexpected format: {raw!r}")

    def _normalize_kind(self) -> None:
        """Нормализация kind (мягкая валидация + fallback)."""
        allowed = {"vuln", "misconfig", "suspicious", "web_exposure", "error", "info"}
        aliases = {
            "vulnerability": "vuln",
            "misconfiguration": "misconfig",
            "config": "misconfig",
            "sus": "suspicious",
            "web-exposure": "web_exposure",
            "webexposure": "web_exposure",
            "err": "error",
        }

        raw = self.kind
        kind_val = self.kind if self.kind is not None else "info"
        if not isinstance(kind_val, str):
            kind_val = str(kind_val)

        kind = kind_val.strip().lower()
        kind = kind.strip("!.,;: ")
        kind = aliases.get(kind, kind)

        if kind not in allowed:
            self.metadata.setdefault("kind_raw", json_safe(raw))
            self.metadata.setdefault("kind_invalid", True)
            kind = "info"

        self.kind = kind

    def to_json(self) -> Dict[str, Any]:
        return {
            "id": str(self.id),
            "kind": self.kind,
            "message": self.message,
            "severity": self.severity,
            "instance_root": str(self.instance_root),
            "component_name": self.component_name,
            "metadata": json_safe(self.metadata or {}),
            "evidence": json_safe(self.evidence or {}),
        }


@dataclass
class Result:
    """Результат работы сканера — контракт между движком и CLI/репортингом."""

    status: str
    host: Optional[str] = None
    root: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    target_mode: str = "local"
    target_metadata: Dict[str, Any] = field(default_factory=dict)

    # Основной структурированный вывод.
    cms_data: Dict[str, List[Instance]] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)

    def to_json(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "host": self.host,
            "root": self.root,
            "details": json_safe(self.details or {}),
            "target_mode": self.target_mode,
            "target_metadata": json_safe(self.target_metadata or {}),
            "cms_data": {k: [i.to_json() for i in v] for k, v in (self.cms_data or {}).items()},
            "findings": [f.to_json() for f in (self.findings or [])],
        }


SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")


def _normalize_severity(value: Any) -> tuple[str, Optional[str], bool]:
    """Нормализует severity и не бросает исключения.

    Возвращает (normalized, raw, invalid):
    - normalized: одно из SEVERITIES
    - raw: исходное значение (строкой) или None
    - invalid: True если значение не удалось распознать
    """
    if value is None:
        return "info", None, True

    raw = value if isinstance(value, str) else str(value)
    v = raw.strip().lower()

    aliases = {
        "informational": "info",
        "information": "info",
        "i": "info",
        "warn": "medium",
        "warning": "medium",
        "med": "medium",
        "mid": "medium",
        "moderate": "medium",
        "sev1": "critical",
        "sev2": "high",
        "sev3": "medium",
        "sev4": "low",
        "sev5": "info",
    }

    # убираем очевидные лишние символы вроде "critical!" / "HIGH!!!"
    v = v.strip("!.,;: ")
    v = aliases.get(v, v)

    if v in SEVERITIES:
        return v, raw, False

    return "info", raw, True


def json_safe(value: Any) -> Any:
    """Преобразует значение в JSON-safe структуру (dict/list/str/number/bool/None).

    Использовать для metadata/evidence/details, куда часто попадают Path/bytes/сет-ы и т.п.
    """
    if value is None:
        return None

    if isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, Path):
        return str(value)

    if isinstance(value, bytes):
        # bytes в JSON не сериализуются — сохраняем в читаемом виде.
        try:
            return value.decode("utf-8", errors="replace")
        except Exception:
            return str(value)

    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            out[str(k)] = json_safe(v)
        return out

    if isinstance(value, (list, tuple, set)):
        return [json_safe(v) for v in value]

    # Dataclass/модель с to_json()
    to_json = getattr(value, "to_json", None)
    if callable(to_json):
        try:
            return json_safe(to_json())
        except Exception:
            return str(value)

    return str(value)


__all__ = ["Component", "Instance", "Finding", "Result", "SEVERITIES", "json_safe"]
