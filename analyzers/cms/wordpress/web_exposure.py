"""Минимальные WordPress web exposure rules для generic engine API.

Contract for ``analyzers.cms.<cms>.web_exposure`` modules:

Minimal static contract:
- ``classify_relative_path(rel_path: str) -> Optional[dict[str, Any]]``
  Required. Used to classify relative file paths into static web exposure rules.

Optional static helpers:
- ``get_default_paths(ctx: ScanContext) -> list[str]``
  Optional. Supplies CMS-specific default paths for static checks.
- ``rule_from_suspicious_finding(finding: Finding, rel_path: str) -> Optional[dict[str, Any]]``
  Optional. Reuses suspicious-file metadata when building static candidates.

Optional service contract:
- ``iter_service_candidate_specs(inst: Instance, inst_root: Path) -> list[dict[str, Any]]``
  Optional. Supplies PHP-like service candidates.
- ``build_service_finding(...) -> Finding``
  Optional, but required together with ``iter_service_candidate_specs`` if the
  module wants the engine to emit service findings.
- ``should_emit_accessible(ctx: ScanContext, candidate: Any) -> bool``
  Optional gate for non-source HTTP 200 service signals.
- ``should_emit_restricted(ctx: ScanContext, candidate: Any) -> bool``
  Optional gate for HTTP 401/403 service signals.

If a helper is absent, the engine degrades gracefully and skips only the
corresponding capability instead of failing the whole analyzer.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from analyzers.common.config import get_analyzer_cms_config, get_bool, get_list
from analyzers.common.path_utils import file_ext, normalize_relative_config_path
from core.context import ScanContext
from core.models import Finding, Instance


_DEFAULT_PATHS: tuple[str, ...] = ()
_ARCHIVE_SUFFIXES: tuple[str, ...] = (
    ".zip",
    ".7z",
    ".rar",
    ".tar",
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tgz",
)
_TEXT_BACKUP_SUFFIXES: tuple[str, ...] = (".bak", ".old", ".orig", ".tmp", ".swp")
_RULE_TEMPLATES: dict[str, dict[str, Any]] = {
    "env": {"id_suffix": "ENV", "file_kind": "env", "severity": "high", "binary": False},
    "git_head": {"id_suffix": "GIT-HEAD", "file_kind": "git_head", "severity": "high", "binary": False},
    "config_backup": {
        "id_suffix": "CONFIG-BACKUP",
        "file_kind": "config_backup",
        "severity": "high",
        "binary": False,
    },
    "sql_dump": {"id_suffix": "SQL-DUMP", "file_kind": "sql_dump", "severity": "high", "binary": False},
    "archive": {"id_suffix": "ARCHIVE", "file_kind": "archive", "severity": "high", "binary": True},
    "log": {"id_suffix": "LOG", "file_kind": "log", "severity": "medium", "binary": False},
    "backup_artifact": {
        "id_suffix": "BACKUP-ARTIFACT",
        "file_kind": "backup_artifact",
        "severity": "medium",
        "binary": False,
    },
}
_SUSPICIOUS_ID_TO_RULE: dict[str, str] = {
    "SUSPICIOUS-ENV-FILE": "env",
    "SUSPICIOUS-CONFIG-BACKUP": "config_backup",
    "SUSPICIOUS-SQL-DUMP": "sql_dump",
    "SUSPICIOUS-ARCHIVE-FILE": "archive",
    "SUSPICIOUS-BACKUP-ARTIFACT": "backup_artifact",
    "SUSPICIOUS-LOG-FILE": "log",
}


def _cms_config(ctx: ScanContext) -> dict[str, Any]:
    """Читает WordPress-specific подсекцию конфига web exposure."""

    return get_analyzer_cms_config(ctx, "web_exposure", "wordpress")


def _build_file_rule(rule_name: str, *, file_kind: Optional[str] = None) -> Optional[dict[str, Any]]:
    """Преобразует внутреннее имя правила в payload, ожидаемый engine-ом."""

    template = _RULE_TEMPLATES.get(rule_name)
    if template is None:
        return None
    return {
        "rule": rule_name,
        "id_suffix": str(template["id_suffix"]),
        "file_kind": file_kind or str(template["file_kind"]),
        "severity": str(template["severity"]),
        "binary": bool(template["binary"]),
    }


def get_default_paths(ctx: ScanContext) -> list[str]:
    """Возвращает WordPress default paths, настроенные для static exposure checks."""

    cms_cfg = _cms_config(ctx)
    default_paths: list[str] = []
    seen: set[str] = set()
    for item in get_list(cms_cfg, "default_paths", list(_DEFAULT_PATHS)):
        rel_path = normalize_relative_config_path(item)
        if not rel_path or rel_path in seen:
            continue
        seen.add(rel_path)
        default_paths.append(rel_path)
    return default_paths


def rule_from_suspicious_finding(finding: Finding, rel_path: str) -> Optional[dict[str, Any]]:
    """Переиспользует suspicious-file классификацию при построении static exposure candidates."""

    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    rule_name = str(metadata.get("rule", "")).strip().lower()
    if rule_name not in _RULE_TEMPLATES:
        raw_id = str(getattr(finding, "id", "") or "")
        suffix = raw_id.split("-", 1)[1] if "-" in raw_id else raw_id
        rule_name = _SUSPICIOUS_ID_TO_RULE.get(suffix, "")
    if rule_name not in _RULE_TEMPLATES:
        return classify_relative_path(rel_path)
    file_kind = metadata.get("file_kind")
    return _build_file_rule(
        rule_name,
        file_kind=str(file_kind).strip().lower() if file_kind is not None else None,
    )


def classify_relative_path(rel_path: str) -> Optional[dict[str, Any]]:
    """Классифицирует относительный путь в базовое WordPress static exposure rule."""

    rel_posix = normalize_relative_config_path(rel_path)
    if not rel_posix:
        return None

    lower_name = Path(rel_posix).name.lower()
    lower_rel = rel_posix.lower()
    if lower_name == ".env" or lower_name.startswith(".env."):
        return _build_file_rule("env")
    if lower_rel == ".git/head":
        return _build_file_rule("git_head")
    if lower_name in {"wp-config.php.bak", "wp-config.php~", "wp-config.php.old", "wp-config.php.orig"}:
        return _build_file_rule("config_backup")
    if lower_name.endswith(".sql"):
        return _build_file_rule("sql_dump")
    if file_ext(lower_name) in _ARCHIVE_SUFFIXES:
        return _build_file_rule("archive")
    if lower_name.endswith(".log"):
        return _build_file_rule("log")
    if lower_name.endswith("~") or file_ext(lower_name) in _TEXT_BACKUP_SUFFIXES:
        return _build_file_rule("backup_artifact")
    return None


def iter_service_candidate_specs(inst: Instance, inst_root: Path) -> list[dict[str, Any]]:
    """Возвращает service-кандидатов для WordPress.

    WordPress extension пока намеренно минимальный, поэтому PHP service
    candidates здесь ещё не эмитятся.
    """

    return []


def should_emit_accessible(ctx: ScanContext, candidate: Any) -> bool:
    """Решает, нужно ли репортить non-source 200 response для WordPress."""

    return get_bool(_cms_config(ctx), "emit_presence_findings", False)


def should_emit_restricted(ctx: ScanContext, candidate: Any) -> bool:
    """Решает, нужно ли репортить 401/403 presence signal для WordPress."""

    return get_bool(_cms_config(ctx), "emit_restricted_presence_findings", False)


def _normalized_component_payload(component_payload: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Возвращает component metadata для service finding из единого engine-level source of truth."""

    merged: dict[str, Any] = {}
    for key, value in (component_payload or {}).items():
        if value not in {None, ""}:
            merged[key] = value
    return merged


def build_service_finding(
    *,
    prefix: str,
    instance_root: Path,
    candidate: Any,
    url: str,
    http_result: Any,
    exposure_mode: str,
    match_type: Optional[str],
    matched_bytes: int,
    component_payload: Optional[dict[str, Any]] = None,
) -> Finding:
    """Строит placeholder-finding для WordPress service-сценария, если API будет включён позже."""

    merged_component_payload = _normalized_component_payload(component_payload)
    metadata: dict[str, Any] = {
        "relative_path": getattr(candidate, "relative_path", ""),
        "url": url,
        "status_code": getattr(http_result, "status_code", 0),
        "exposure_mode": exposure_mode,
        "match_type": match_type,
        "matched_bytes": matched_bytes,
    }
    if merged_component_payload:
        metadata.update(merged_component_payload)

    return Finding(
        id=f"{prefix}-WEB-EXPOSURE-SERVICE-PRESENCE",
        kind="web_exposure",
        message="WordPress service exposure detected",
        severity="low",
        instance_root=str(instance_root),
        component_name=merged_component_payload.get("component_name"),
        metadata=metadata,
    )


__all__ = [
    "build_service_finding",
    "classify_relative_path",
    "get_default_paths",
    "iter_service_candidate_specs",
    "rule_from_suspicious_finding",
    "should_emit_accessible",
    "should_emit_restricted",
]
