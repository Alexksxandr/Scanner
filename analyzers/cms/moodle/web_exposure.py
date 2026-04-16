"""Moodle-specific правила web exposure, default paths и PHP service semantics.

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
  Optional gate for weak component PHP presence on HTTP 200 without a verified
  source match.
- ``should_emit_restricted(ctx: ScanContext, candidate: Any) -> bool``
  Optional gate for weak component PHP presence on HTTP 401/403.

If a helper is absent, the engine degrades gracefully and skips only the
corresponding capability instead of failing the whole analyzer.

For Moodle PHP service candidates, root ``config.php`` / ``version.php``
findings are emitted only for verified source exposure (HTTP 200 with a local
content match). Weak presence findings for component PHP files are controlled
by ``emit_component_php_presence_findings``.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Any, Optional

from analyzers.common.config import get_analyzer_cms_config, get_bool, get_list
from analyzers.common.path_utils import file_ext, normalize_posix_path, normalize_relative_config_path, normalize_relative_path
from core.context import ScanContext
from core.filesystem import is_container_path, join_target_path, normalize_container_path, relpath_target
from core.models import Finding, Instance


_DEFAULT_PATHS: tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.production",
    ".git/HEAD",
    "config.php.bak",
    "config.php~",
    "config.php.old",
    "config.php.orig",
    "dump.sql",
    "db.sql",
    "database.sql",
    "backup.sql",
    "backup.zip",
    "site.zip",
    "backup.tar.gz",
    "debug.log",
)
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
    """Читает Moodle-specific подсекцию конфига web exposure."""

    return get_analyzer_cms_config(ctx, "web_exposure", "moodle")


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


def _normalized_rule_name(value: Any) -> Optional[str]:
    """Нормализует имя правила и оставляет только поддерживаемые этим модулем правила."""

    if value is None:
        return None
    rule_name = str(value).strip().lower()
    return rule_name if rule_name in _RULE_TEMPLATES else None


def _is_sql_dump_like(name: str, rel_path: str) -> bool:
    """Определяет SQL dump-like пути для Moodle web exposure candidates."""

    if not name.endswith(".sql"):
        return False

    parts = [part for part in normalize_posix_path(rel_path).split("/") if part]
    dump_like_names = {"dump.sql", "backup.sql", "db.sql", "database.sql", "sql_dump.sql"}
    dump_like_name_tokens = {"dump", "backup", "export", "snapshot"}
    dump_like_path_tokens = {"dump", "dumps", "backup", "backups", "sql-dumps", "db-dumps"}

    if name in dump_like_names:
        return True
    if any(token in name for token in dump_like_name_tokens):
        return True
    return any(part in dump_like_path_tokens for part in parts)


def _normalize_component_root(component_path: Any, inst_root: Any) -> Optional[tuple[Any, str]]:
    """Нормализует корень компонента для поиска Moodle component candidates."""

    if component_path is None or not str(component_path).strip():
        return None

    root_text = str(inst_root).strip()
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
        return join_target_path(root_text, *PurePosixPath(rel_path).parts), rel_path

    inst_root_path = inst_root if isinstance(inst_root, Path) else Path(str(inst_root)).expanduser()
    raw_path = Path(raw_value).expanduser()
    if raw_path.is_absolute():
        try:
            component_root = raw_path.resolve(strict=False)
        except Exception:
            component_root = raw_path
        rel_path = normalize_relative_path(component_root, inst_root_path)
        rel_path = normalize_relative_config_path(rel_path or "")
        if not rel_path:
            return None
        return component_root, rel_path

    rel_path = normalize_relative_config_path(raw_value)
    if not rel_path:
        return None
    return inst_root_path.joinpath(*PurePosixPath(rel_path).parts), rel_path


def _service_file_kind(scope: str, php_file_type: str) -> str:
    """Преобразует scope/type service-кандидата в нормализованный file kind."""

    if scope == "component":
        if php_file_type == "config_php":
            return "component_config_php"
        return "component_version_php"
    if php_file_type == "config_php":
        return "root_config_php"
    return "root_version_php"


def _php_rule_name(scope: str, php_file_type: str, exposure_mode: str) -> str:
    """Строит нормализованный rule key для PHP service finding."""

    prefix = "component" if scope == "component" else "root"
    name = "config" if php_file_type == "config_php" else "version"
    return f"{prefix}_{name}_{exposure_mode}"


def _php_finding_id(prefix: str, scope: str, php_file_type: str, exposure_mode: str) -> str:
    """Строит стабильный finding ID для Moodle PHP service finding."""

    scope_part = "COMPONENT" if scope == "component" else "ROOT"
    file_part = "CONFIG" if php_file_type == "config_php" else "VERSION"
    mode_part = {
        "source_exposed": "SOURCE",
        "accessible": "ACCESSIBLE",
        "restricted": "RESTRICTED",
    }[exposure_mode]
    return f"{prefix}-WEB-EXPOSURE-{scope_part}-{file_part}-{mode_part}"


def _php_finding_message(scope: str, php_file_type: str, exposure_mode: str) -> str:
    """Строит человекочитаемое сообщение для Moodle PHP service finding."""

    file_name = "config.php" if php_file_type == "config_php" else "version.php"
    subject = "component" if scope == "component" else "root"
    if exposure_mode == "source_exposed":
        return f"Verified raw PHP source exposure of {subject} {file_name}"
    if exposure_mode == "accessible":
        return f"{subject.capitalize()} {file_name} is accessible over HTTP"
    return f"{subject.capitalize()} {file_name} indicates restricted presence over HTTP"


def _php_severity_for_mode(exposure_mode: str) -> str:
    """Преобразует режим service exposure в итоговую severity."""

    return "high" if exposure_mode == "source_exposed" else "low"


def _confidence_for_match_type(match_type: Optional[str]) -> str:
    """Преобразует силу сравнения source-контента в confidence для отчёта."""

    if match_type == "exact":
        return "high"
    if match_type == "prefix":
        return "medium"
    return "low"


def get_default_paths(ctx: ScanContext) -> list[str]:
    """Возвращает Moodle default paths, настроенные для static exposure checks."""

    cms_cfg = _cms_config(ctx)
    raw_paths = get_list(cms_cfg, "default_paths", list(_DEFAULT_PATHS))
    default_paths: list[str] = []
    seen: set[str] = set()
    for item in raw_paths:
        rel_path = normalize_relative_config_path(item)
        if not rel_path or rel_path in seen:
            continue
        seen.add(rel_path)
        default_paths.append(rel_path)
    return default_paths


def rule_from_suspicious_finding(finding: Finding, rel_path: str) -> Optional[dict[str, Any]]:
    """Переиспользует suspicious-file классификацию при построении static exposure candidates."""

    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    rule_name = _normalized_rule_name(metadata.get("rule"))
    if rule_name is None:
        raw_id = str(getattr(finding, "id", "") or "")
        suffix = raw_id.split("-", 1)[1] if "-" in raw_id else raw_id
        rule_name = _SUSPICIOUS_ID_TO_RULE.get(suffix)
    if rule_name is None:
        return classify_relative_path(rel_path)

    file_kind = metadata.get("file_kind")
    file_kind_str = str(file_kind).strip().lower() if file_kind is not None else None
    return _build_file_rule(rule_name, file_kind=file_kind_str)


def classify_relative_path(rel_path: str) -> Optional[dict[str, Any]]:
    """Классифицирует относительный путь в Moodle static exposure rule."""

    rel_posix = normalize_relative_config_path(rel_path)
    if not rel_posix:
        return None

    path_obj = PurePosixPath(rel_posix)
    lower_name = path_obj.name.lower()
    lower_rel = rel_posix.lower()

    if lower_name == ".env" or lower_name.startswith(".env."):
        return _build_file_rule("env")
    if lower_rel == ".git/head":
        return _build_file_rule("git_head")
    if lower_name in {"config.php.bak", "config.php~", "config.php.old", "config.php.orig"}:
        return _build_file_rule("config_backup")
    if _is_sql_dump_like(lower_name, lower_rel):
        return _build_file_rule("sql_dump")
    if file_ext(lower_name) in _ARCHIVE_SUFFIXES:
        return _build_file_rule("archive")
    if lower_name.endswith(".log"):
        return _build_file_rule("log")
    if lower_name.endswith("~") or file_ext(lower_name) in _TEXT_BACKUP_SUFFIXES:
        return _build_file_rule("backup_artifact")
    return None


def iter_service_candidate_specs(inst: Instance, inst_root: Any, ctx: ScanContext | None = None) -> list[dict[str, Any]]:
    """Собирает root/component PHP service candidates Moodle, которые существуют на диске."""

    candidates: dict[str, dict[str, Any]] = {}

    def add_candidate(
        *,
        file_path: Any,
        relative_path: str,
        scope: str,
        php_file_type: str,
    ) -> None:
        """Добавляет кандидата только один раз и только если локальный файл существует."""

        if ctx is not None and ctx.fs is not None:
            if not ctx.fs.is_file(str(file_path)):
                return
        elif not Path(str(file_path)).is_file():
            return

        key = f"{inst_root}|{file_path}"
        item = candidates.get(key)
        if item is not None:
            return

        candidates[key] = {
            "file_path": file_path,
            "relative_path": relative_path,
            "scope": scope,
            "php_file_type": php_file_type,
            "file_kind": _service_file_kind(scope, php_file_type),
            "source": "component_candidate" if scope == "component" else "root_candidate",
        }

    for filename, php_file_type in (("config.php", "config_php"), ("version.php", "version_php")):
        add_candidate(
            file_path=join_target_path(inst_root, filename),
            relative_path=filename,
            scope="root",
            php_file_type=php_file_type,
        )

    for component in getattr(inst, "components", []) or []:
        normalized = _normalize_component_root(getattr(component, "path", None), inst_root)
        if normalized is None:
            continue

        component_root, component_rel_path = normalized
        for filename, php_file_type in (("config.php", "config_php"), ("version.php", "version_php")):
            add_candidate(
                file_path=join_target_path(component_root, filename),
                relative_path=PurePosixPath(component_rel_path, filename).as_posix(),
                scope="component",
                php_file_type=php_file_type,
            )

    return list(candidates.values())


def should_emit_accessible(ctx: ScanContext, candidate: Any) -> bool:
    """Решает, нужно ли репортить non-source 200 response для Moodle."""

    if getattr(candidate, "scope", "") != "component":
        return False
    return get_bool(_cms_config(ctx), "emit_component_php_presence_findings", False)


def should_emit_restricted(ctx: ScanContext, candidate: Any) -> bool:
    """Решает, нужно ли репортить 401/403 presence signal для Moodle."""

    if getattr(candidate, "scope", "") != "component":
        return False
    return get_bool(_cms_config(ctx), "emit_component_php_presence_findings", False)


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
    instance_root: Any,
    candidate: Any,
    url: str,
    http_result: Any,
    exposure_mode: str,
    match_type: Optional[str],
    matched_bytes: int,
    component_payload: Optional[dict[str, Any]] = None,
) -> Finding:
    """Строит итоговый Moodle finding для сигнала PHP service exposure."""

    merged_component_payload = _normalized_component_payload(component_payload)
    metadata: dict[str, Any] = {
        "rule": _php_rule_name(candidate.scope, candidate.php_file_type, exposure_mode),
        "relative_path": candidate.relative_path,
        "url": url,
        "status_code": http_result.status_code,
        "content_type": http_result.content_type,
        "final_url": http_result.final_url,
        "file_kind": candidate.file_kind,
        "php_file_type": candidate.php_file_type,
        "scope": candidate.scope,
        "exposure_mode": exposure_mode,
        "response_bytes_read": len(http_result.body),
        "response_content_length": http_result.content_length,
        "match_type": match_type,
        "confidence": _confidence_for_match_type(match_type) if match_type else "low",
        "source": candidate.source,
    }
    if merged_component_payload:
        metadata.update(merged_component_payload)

    evidence: dict[str, Any] = {"path": str(candidate.file_path)}
    if matched_bytes > 0:
        evidence["matched_bytes"] = matched_bytes

    return Finding(
        id=_php_finding_id(prefix, candidate.scope, candidate.php_file_type, exposure_mode),
        kind="web_exposure",
        message=_php_finding_message(candidate.scope, candidate.php_file_type, exposure_mode),
        severity=_php_severity_for_mode(exposure_mode),
        instance_root=str(instance_root),
        component_name=merged_component_payload.get("component_name"),
        metadata=metadata,
        evidence=evidence,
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
