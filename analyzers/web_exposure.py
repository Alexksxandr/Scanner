"""Анализатор web exposure.

Модуль проверяет, отдаются ли по HTTP файлы, которые реально существуют на
диске.

Внутри есть два слоя логики:
- v1 подтверждает exposure для файлов статического типа только тогда,
  когда HTTP-ответ совпадает с локальным файлом;
- v2 проверяет root/component PHP-файлы служебного назначения и различает
  подтверждённую отдачу исходника, обычную доступность и restricted-сигналы.
"""

from __future__ import annotations

import logging
import socket
import ssl
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Optional
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from core.context import ScanContext
from core.models import Finding, Result

logger = logging.getLogger("analyzers.web_exposure")


_DEFAULT_SCHEMES: tuple[str, ...] = ("http",)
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
_RULE_TEMPLATES: Dict[str, Dict[str, Any]] = {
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
_SUSPICIOUS_ID_TO_RULE: Dict[str, str] = {
    "SUSPICIOUS-ENV-FILE": "env",
    "SUSPICIOUS-CONFIG-BACKUP": "config_backup",
    "SUSPICIOUS-SQL-DUMP": "sql_dump",
    "SUSPICIOUS-ARCHIVE-FILE": "archive",
    "SUSPICIOUS-BACKUP-ARTIFACT": "backup_artifact",
    "SUSPICIOUS-LOG-FILE": "log",
}


@dataclass(frozen=True)
class _AnalyzerConfig:
    timeout_seconds: float
    max_compare_bytes: int
    follow_redirects: bool
    emit_root_php_restricted_findings: bool
    emit_component_version_presence_findings: bool
    schemes: tuple[str, ...]
    default_paths: tuple[str, ...]
    max_examples: int


@dataclass(frozen=True)
class _FileRule:
    rule: str
    id_suffix: str
    file_kind: str
    severity: str
    binary: bool


@dataclass
class _Candidate:
    instance_root: str
    file_path: Path
    relative_path: str
    rule: _FileRule
    sources: set[str] = field(default_factory=set)
    urls: List[str] = field(default_factory=list)

    def preferred_source(self) -> str:
        if "suspicious_finding" in self.sources:
            return "suspicious_finding"
        return "default_path"


@dataclass
class _PhpServiceCandidate:
    instance_root: str
    file_path: Path
    relative_path: str
    scope: str
    php_file_type: str
    file_kind: str
    component_name: Optional[str] = None
    component_type: Optional[str] = None
    component_path: Optional[str] = None
    urls: List[str] = field(default_factory=list)

    def source_label(self) -> str:
        if self.scope == "component":
            return "component_candidate"
        return "root_candidate"


@dataclass(frozen=True)
class _HttpResult:
    status_code: int
    content_type: str
    content_length: Optional[int]
    final_url: str
    body: bytes
    truncated: bool


@dataclass(frozen=True)
class _CompareResult:
    matched: bool
    match_type: Optional[str]
    matched_bytes: int


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Возвращает 30x-ответ как есть и не следует по редиректу."""

    def _return_response_without_redirect(self, req, fp, code, msg, headers):  # type: ignore[no-untyped-def]
        return fp

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None

    http_error_301 = _return_response_without_redirect
    http_error_302 = _return_response_without_redirect
    http_error_303 = _return_response_without_redirect
    http_error_307 = _return_response_without_redirect
    http_error_308 = _return_response_without_redirect


def _get_analyzer_cfg(ctx: ScanContext) -> _AnalyzerConfig:
    """Читает конфиг analyzer-а и подставляет безопасные значения по умолчанию."""

    cfg: Dict[str, Any] = {}
    if isinstance(ctx.config, dict):
        cfg = (ctx.config.get("analyzers", {}) or {}).get("web_exposure", {}) or {}

    def _int(key: str, default: int) -> int:
        try:
            value = int(cfg.get(key, default))
        except Exception:
            return default
        return value if value > 0 else default

    def _float(key: str, default: float) -> float:
        try:
            value = float(cfg.get(key, default))
        except Exception:
            return default
        return value if value > 0 else default

    def _bool(key: str, default: bool) -> bool:
        raw = cfg.get(key, default)
        if isinstance(raw, bool):
            return raw
        if isinstance(raw, (int, float)):
            return bool(raw)
        if isinstance(raw, str):
            value = raw.strip().lower()
            if value in {"1", "true", "yes", "on"}:
                return True
            if value in {"0", "false", "no", "off"}:
                return False
        return default

    raw_schemes = cfg.get("schemes", list(_DEFAULT_SCHEMES))
    schemes_list = raw_schemes if isinstance(raw_schemes, list) else list(_DEFAULT_SCHEMES)
    schemes: List[str] = []
    seen_schemes: set[str] = set()
    for item in schemes_list:
        scheme = str(item).strip().lower()
        if not scheme or scheme in seen_schemes:
            continue
        if scheme not in {"http", "https"}:
            continue
        seen_schemes.add(scheme)
        schemes.append(scheme)
    if not schemes:
        schemes = list(_DEFAULT_SCHEMES)

    raw_default_paths = cfg.get("default_paths", list(_DEFAULT_PATHS))
    default_paths_list = raw_default_paths if isinstance(raw_default_paths, list) else list(_DEFAULT_PATHS)
    default_paths: List[str] = []
    seen_paths: set[str] = set()
    for item in default_paths_list:
        rel_path = _normalize_relative_config_path(str(item))
        if not rel_path or rel_path in seen_paths:
            continue
        seen_paths.add(rel_path)
        default_paths.append(rel_path)

    return _AnalyzerConfig(
        timeout_seconds=_float("timeout_seconds", 5.0),
        max_compare_bytes=_int("max_compare_bytes", 65536),
        follow_redirects=_bool("follow_redirects", False),
        emit_root_php_restricted_findings=_bool("emit_root_php_restricted_findings", False),
        emit_component_version_presence_findings=_bool(
            "emit_component_version_presence_findings",
            _bool("emit_component_version_accessible_findings", False),
        ),
        schemes=tuple(schemes),
        default_paths=tuple(default_paths),
        max_examples=_int("max_examples", 10),
    )


def _iter_instances(result: Result) -> Iterable[object]:
    """Итерирует CMS instances из общего контейнера result."""

    for instances in (result.cms_data or {}).values():
        if not instances:
            continue
        for inst in instances:
            yield inst


def _normalize_instance_root(root_str: Any) -> Optional[Path]:
    """Нормализует путь к корню instance, даже если он ещё не существует."""

    if not root_str or not str(root_str).strip():
        return None
    try:
        return Path(str(root_str)).expanduser().resolve(strict=False)
    except Exception:
        return Path(str(root_str)).expanduser()


def _normalize_relative_config_path(value: str) -> str:
    """Нормализует относительный путь из конфига в аккуратный POSIX-вид."""

    raw = value.strip().replace("\\", "/")
    if not raw:
        return ""
    parts = [part for part in PurePosixPath(raw.lstrip("/")).parts if part not in {"", "."}]
    return PurePosixPath(*parts).as_posix() if parts else ""


def _normalize_relative_path(path: Path, root: Path) -> Optional[str]:
    """Возвращает путь относительно ``root``, если он принадлежит instance."""

    try:
        rel = path.relative_to(root)
        return rel.as_posix()
    except Exception:
        return None


def _build_file_rule(rule_name: str, *, file_kind: Optional[str] = None) -> Optional[_FileRule]:
    """Строит v1-правило из внутренней таблицы политик analyzer-а."""

    template = _RULE_TEMPLATES.get(rule_name)
    if template is None:
        return None
    return _FileRule(
        rule=rule_name,
        id_suffix=str(template["id_suffix"]),
        file_kind=file_kind or str(template["file_kind"]),
        severity=str(template["severity"]),
        binary=bool(template["binary"]),
    )


def _normalized_rule_name(value: Any) -> Optional[str]:
    if value is None:
        return None
    rule_name = str(value).strip().lower()
    return rule_name if rule_name in _RULE_TEMPLATES else None


def _file_rule_from_suspicious_finding(finding: Finding) -> Optional[_FileRule]:
    """Переиспользует классификацию suspicious finding без наследования severity."""

    metadata = finding.metadata or {}

    rule_name = _normalized_rule_name(metadata.get("rule"))
    if rule_name is None:
        raw_id = str(getattr(finding, "id", "") or "")
        suffix = raw_id.split("-", 1)[1] if "-" in raw_id else raw_id
        rule_name = _SUSPICIOUS_ID_TO_RULE.get(suffix)

    if rule_name is None:
        return None

    file_kind = metadata.get("file_kind")
    file_kind_str = str(file_kind).strip().lower() if file_kind is not None else None
    return _build_file_rule(rule_name, file_kind=file_kind_str)


def _classify_file(rel_path: str) -> Optional[_FileRule]:
    """Классифицирует v1 static-like файлы по относительному пути."""

    rel_posix = rel_path.replace("\\", "/").strip("/")
    if not rel_posix:
        return None

    path_obj = PurePosixPath(rel_posix)
    name = path_obj.name.lower()
    lower_rel = rel_posix.lower()

    if name == ".env" or name.startswith(".env."):
        return _build_file_rule("env")

    if lower_rel == ".git/head":
        return _build_file_rule("git_head")

    if name in {"config.php.bak", "config.php~", "config.php.old", "config.php.orig"}:
        return _build_file_rule("config_backup")

    if _is_sql_dump_like(name=name, rel_path=lower_rel):
        return _build_file_rule("sql_dump")

    if _file_ext(name) in _ARCHIVE_SUFFIXES:
        return _build_file_rule("archive")

    if name.endswith(".log"):
        return _build_file_rule("log")

    if name.endswith("~") or _file_ext(name) in _TEXT_BACKUP_SUFFIXES:
        return _build_file_rule("backup_artifact")

    return None


def _file_ext(name: str) -> str:
    lower = name.lower()
    for suffix in (".tar.gz", ".tar.bz2", ".tar.xz"):
        if lower.endswith(suffix):
            return suffix
    return PurePosixPath(lower).suffix or ""


def _is_sql_dump_like(name: str, rel_path: str) -> bool:
    """Эвристически определяет SQL dump по имени файла и сегментам пути."""

    if not name.endswith(".sql"):
        return False

    parts = [p for p in rel_path.split("/") if p]

    dump_like_names = {"dump.sql", "backup.sql", "db.sql", "database.sql", "sql_dump.sql"}
    dump_like_name_tokens = {"dump", "backup", "export", "snapshot"}
    dump_like_path_tokens = {"dump", "dumps", "backup", "backups", "sql-dumps", "db-dumps"}

    if name in dump_like_names:
        return True
    if any(token in name for token in dump_like_name_tokens):
        return True
    return any(part in dump_like_path_tokens for part in parts)


def _host_parts(host: str) -> tuple[str, str]:
    """Разбирает ``ctx.host`` на netloc и опциональный base path."""

    raw = str(host or "").strip()
    if not raw:
        return "", ""

    candidate = raw if "://" in raw else f"//{raw}"
    parsed = urllib_parse.urlsplit(candidate)

    netloc = parsed.netloc or parsed.path
    base_path = parsed.path if parsed.netloc else ""
    return netloc.strip(), base_path.strip("/")


def _build_url(host: str, scheme: str, rel_path: str) -> Optional[str]:
    """Строит URL кандидата из scheme, host и относительного пути."""

    netloc, base_path = _host_parts(host)
    if not netloc:
        return None

    rel_posix = rel_path.replace("\\", "/").strip("/")
    encoded_base = urllib_parse.quote(base_path, safe="/") if base_path else ""
    encoded_rel = urllib_parse.quote(rel_posix, safe="/")

    parts: List[str] = []
    if encoded_base:
        parts.append(encoded_base)
    if encoded_rel:
        parts.append(encoded_rel)

    path = "/" + "/".join(parts)
    return urllib_parse.urlunsplit((scheme, netloc, path, "", ""))


def _read_http_result(response: Any, body_limit: int) -> _HttpResult:
    """Читает метаданные ответа и не больше ``body_limit`` байт тела."""

    headers = getattr(response, "headers", {})
    status_code = int(getattr(response, "status", 0) or response.getcode() or 0)
    content_type = str(headers.get("Content-Type", "") or "")
    content_length = _parse_content_length(headers.get("Content-Length"))
    body = response.read(body_limit + 1) if body_limit > 0 else response.read()
    truncated = body_limit > 0 and len(body) > body_limit
    if truncated:
        body = body[:body_limit]

    return _HttpResult(
        status_code=status_code,
        content_type=content_type,
        content_length=content_length,
        final_url=str(response.geturl() or ""),
        body=body,
        truncated=truncated,
    )


def _parse_content_length(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        parsed = int(str(value).strip())
    except Exception:
        return None
    return parsed if parsed >= 0 else None


def _read_local_bytes(path: Path, max_bytes: int) -> bytes:
    with path.open("rb") as fh:
        return fh.read(max_bytes)


def _normalize_text_content(data: bytes) -> bytes:
    """Применяет лёгкую текстовую нормализацию, разрешённую политикой."""

    normalized = data.replace(b"\r\n", b"\n")
    if normalized.endswith(b"\n"):
        normalized = normalized[:-1]
    return normalized


def _looks_binary(sample: bytes) -> bool:
    return b"\x00" in sample


def _confidence_for_match_type(match_type: Optional[str]) -> str:
    """Преобразует тип совпадения в confidence для отчёта."""

    if match_type == "exact":
        return "high"
    if match_type == "prefix":
        return "medium"
    return "low"


def _compare_contents(
    *,
    local_bytes: bytes,
    response_body: bytes,
    local_size: int,
    max_compare_bytes: int,
    binary: bool,
    response_truncated: bool,
) -> _CompareResult:
    """Сравнивает локальное и удалённое содержимое как точное или префиксное совпадение."""

    exact = local_size <= max_compare_bytes

    if binary:
        if exact:
            matched = not response_truncated and local_bytes == response_body
            return _CompareResult(matched=matched, match_type="exact" if matched else None, matched_bytes=len(local_bytes) if matched else 0)

        compare_size = len(local_bytes)
        matched = len(response_body) >= compare_size and response_body[:compare_size] == local_bytes
        return _CompareResult(
            matched=matched,
            match_type="prefix" if matched else None,
            matched_bytes=compare_size if matched else 0,
        )

    local_cmp = _normalize_text_content(local_bytes)
    response_cmp = _normalize_text_content(response_body)

    if exact:
        matched = not response_truncated and local_cmp == response_cmp
        return _CompareResult(
            matched=matched,
            match_type="exact" if matched else None,
            matched_bytes=len(local_cmp) if matched else 0,
        )

    matched = len(response_cmp) >= len(local_cmp) and response_cmp[: len(local_cmp)] == local_cmp
    return _CompareResult(
        matched=matched,
        match_type="prefix" if matched else None,
        matched_bytes=len(local_cmp) if matched else 0,
    )


def _response_read_limit(local_size: int, max_compare_bytes: int, binary: bool) -> int:
    """Выбирает лимит чтения тела ответа, достаточный для последующего сравнения."""

    if binary:
        if local_size <= max_compare_bytes:
            return max(local_size, 1)
        return max(max_compare_bytes, 1)

    if local_size <= max_compare_bytes:
        return max(local_size * 2, 1)
    return max(max_compare_bytes * 2, 1)


def _candidate_key(instance_root: str, file_path: Path) -> str:
    try:
        return f"{instance_root}|{file_path.resolve(strict=False)}"
    except Exception:
        return f"{instance_root}|{file_path}"


def _candidate_url_key(candidate: _Candidate, url: str) -> str:
    return f"{candidate.instance_root}|{candidate.file_path}|{url}"


def _php_candidate_url_key(candidate: _PhpServiceCandidate, url: str) -> str:
    return f"{candidate.instance_root}|{candidate.file_path}|{url}"


def _normalize_component_root(component_path: Any, inst_root: Path) -> Optional[tuple[Path, str]]:
    """Нормализует корень компонента и путь относительно instance root.

    Основной контракт: inventory должен отдавать абсолютный ``component.path``.
    Относительные значения поддерживаются только как устаревший fallback.
    """

    if component_path is None or not str(component_path).strip():
        return None

    raw_value = str(component_path).strip()
    raw_path = Path(raw_value).expanduser()

    if raw_path.is_absolute():
        try:
            component_root = raw_path.resolve(strict=False)
        except Exception:
            component_root = raw_path
        rel_path = _normalize_relative_path(component_root, inst_root)
        if rel_path is None:
            return None
        return component_root, rel_path

    rel_path = _normalize_relative_config_path(raw_value)
    if not rel_path:
        return None

    component_root = inst_root.joinpath(*PurePosixPath(rel_path).parts)
    return component_root, rel_path


def _php_file_kind(scope: str, php_file_type: str) -> str:
    if scope == "component":
        if php_file_type == "config_php":
            return "component_config_php"
        return "component_version_php"
    if php_file_type == "config_php":
        return "root_config_php"
    return "root_version_php"


def _php_rule_name(scope: str, php_file_type: str, exposure_mode: str) -> str:
    prefix = "component" if scope == "component" else "root"
    name = "config" if php_file_type == "config_php" else "version"
    return f"{prefix}_{name}_{exposure_mode}"


def _php_finding_id(prefix: str, scope: str, php_file_type: str, exposure_mode: str) -> str:
    scope_part = "COMPONENT" if scope == "component" else "ROOT"
    file_part = "CONFIG" if php_file_type == "config_php" else "VERSION"
    mode_part = {
        "source_exposed": "SOURCE",
        "accessible": "ACCESSIBLE",
        "restricted": "RESTRICTED",
    }[exposure_mode]
    return f"{prefix}-WEB-EXPOSURE-{scope_part}-{file_part}-{mode_part}"


def _php_finding_message(scope: str, php_file_type: str, exposure_mode: str) -> str:
    is_component = scope == "component"
    file_name = "config.php" if php_file_type == "config_php" else "version.php"
    subject = "component" if is_component else "root"

    if exposure_mode == "source_exposed":
        return f"Verified raw PHP source exposure of {subject} {file_name}"
    if exposure_mode == "accessible":
        return f"{subject.capitalize()} {file_name} is accessible over HTTP"
    return f"{subject.capitalize()} {file_name} indicates restricted presence over HTTP"


def _php_severity_for_mode(exposure_mode: str) -> str:
    if exposure_mode == "source_exposed":
        return "high"
    return "low"


def _should_emit_component_version_presence(candidate: _PhpServiceCandidate, analyzer_cfg: _AnalyzerConfig) -> bool:
    """Проверяет, разрешены ли слабые presence-сигналы для component version.php."""

    return not (
        candidate.scope == "component"
        and candidate.php_file_type == "version_php"
        and not analyzer_cfg.emit_component_version_presence_findings
    )


def _collect_php_service_candidates(ctx: ScanContext, inst_root: Path, inst: object, analyzer_cfg: _AnalyzerConfig) -> List[_PhpServiceCandidate]:
    """Собирает существующие root/component PHP-файлы для v2-проверок."""

    candidates: Dict[str, _PhpServiceCandidate] = {}

    def _add_candidate(
        *,
        file_path: Path,
        relative_path: str,
        scope: str,
        php_file_type: str,
        component_name: Optional[str] = None,
        component_type: Optional[str] = None,
        component_path: Optional[str] = None,
    ) -> None:
        if not file_path.exists() or not file_path.is_file():
            return

        key = _candidate_key(str(inst_root), file_path)
        item = candidates.get(key)
        if item is None:
            item = _PhpServiceCandidate(
                instance_root=str(inst_root),
                file_path=file_path,
                relative_path=relative_path,
                scope=scope,
                php_file_type=php_file_type,
                file_kind=_php_file_kind(scope, php_file_type),
                component_name=component_name,
                component_type=component_type,
                component_path=component_path,
            )
            candidates[key] = item

    for filename, php_file_type in (("config.php", "config_php"), ("version.php", "version_php")):
        _add_candidate(
            file_path=inst_root / filename,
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
            relative_path = PurePosixPath(component_rel_path, filename).as_posix()
            _add_candidate(
                file_path=component_root / filename,
                relative_path=relative_path,
                scope="component",
                php_file_type=php_file_type,
                component_name=getattr(component, "name", None),
                component_type=getattr(component, "type", None),
                component_path=component_rel_path,
            )

    seen_urls: set[str] = set()
    for candidate in candidates.values():
        for scheme in analyzer_cfg.schemes:
            url = _build_url(ctx.host, scheme, candidate.relative_path)
            if not url:
                continue
            url_key = _php_candidate_url_key(candidate, url)
            if url_key in seen_urls:
                continue
            seen_urls.add(url_key)
            candidate.urls.append(url)

    return list(candidates.values())


def _collect_candidates(
    ctx: ScanContext,
    result: Result,
    inst_root: Path,
    analyzer_cfg: _AnalyzerConfig,
) -> List[_Candidate]:
    """Собирает и дедуплицирует v1 static-like кандидатов для верификации."""

    candidates: Dict[str, _Candidate] = {}

    for finding in result.findings or []:
        if getattr(finding, "kind", "") != "suspicious":
            continue
        finding_root = _normalize_instance_root(getattr(finding, "instance_root", None))
        if finding_root != inst_root:
            continue

        evidence = getattr(finding, "evidence", {}) or {}
        raw_path = evidence.get("path")
        if not raw_path:
            continue

        file_path = Path(str(raw_path)).expanduser()
        if not file_path.is_absolute():
            file_path = inst_root / file_path

        metadata = getattr(finding, "metadata", {}) or {}
        rel_path = _normalize_relative_config_path(str(metadata.get("relative_path", "")))
        if not rel_path:
            rel_path = _normalize_relative_path(file_path, inst_root)
        if rel_path is None:
            try:
                rel_path = _normalize_relative_path(file_path.resolve(strict=False), inst_root)
            except Exception:
                rel_path = None
        if rel_path is None:
            continue

        if not file_path.exists() or not file_path.is_file():
            continue

        rule = _file_rule_from_suspicious_finding(finding)
        if rule is None:
            rule = _classify_file(rel_path)
        if not rule:
            continue

        key = _candidate_key(str(inst_root), file_path)
        item = candidates.get(key)
        if item is None:
            item = _Candidate(
                instance_root=str(inst_root),
                file_path=file_path,
                relative_path=rel_path,
                rule=rule,
            )
            candidates[key] = item
        item.sources.add("suspicious_finding")

    for rel_path in analyzer_cfg.default_paths:
        file_path = inst_root.joinpath(*PurePosixPath(rel_path).parts)
        if not file_path.exists() or not file_path.is_file():
            continue

        rule = _classify_file(rel_path)
        if not rule:
            continue

        key = _candidate_key(str(inst_root), file_path)
        item = candidates.get(key)
        if item is None:
            item = _Candidate(
                instance_root=str(inst_root),
                file_path=file_path,
                relative_path=rel_path,
                rule=rule,
            )
            candidates[key] = item
        item.sources.add("default_path")

    seen_urls: set[str] = set()
    for candidate in candidates.values():
        for scheme in analyzer_cfg.schemes:
            url = _build_url(ctx.host, scheme, candidate.relative_path)
            if not url:
                continue
            url_key = _candidate_url_key(candidate, url)
            if url_key in seen_urls:
                continue
            seen_urls.add(url_key)
            candidate.urls.append(url)

    return list(candidates.values())


def _summary_example_from_finding(finding: Finding) -> Dict[str, str]:
    """Достаёт компактный пример для summary из полного finding."""

    return {
        "relative_path": str(finding.metadata.get("relative_path", "")),
        "url": str(finding.metadata.get("url", "")),
        "rule": str(finding.metadata.get("rule", "")),
        "match_type": str(finding.metadata.get("match_type", "")),
        "exposure_mode": str(finding.metadata.get("exposure_mode", "")),
        "scope": str(finding.metadata.get("scope", "")),
        "source": str(finding.metadata.get("source", "")),
    }


def _build_php_service_finding(
    *,
    prefix: str,
    instance_root: Path,
    candidate: _PhpServiceCandidate,
    url: str,
    http_result: _HttpResult,
    exposure_mode: str,
    match_type: Optional[str],
    matched_bytes: int,
) -> Finding:
    """Строит нормализованный v2 finding для endpoint-а служебного PHP-файла."""

    metadata: Dict[str, Any] = {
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
        "source": candidate.source_label(),
    }
    if candidate.scope == "component":
        metadata["component_name"] = candidate.component_name
        metadata["component_type"] = candidate.component_type
        metadata["component_path"] = candidate.component_path

    evidence: Dict[str, Any] = {"path": str(candidate.file_path)}
    if matched_bytes > 0:
        evidence["matched_bytes"] = matched_bytes

    return Finding(
        id=_php_finding_id(prefix, candidate.scope, candidate.php_file_type, exposure_mode),
        kind="web_exposure",
        message=_php_finding_message(candidate.scope, candidate.php_file_type, exposure_mode),
        severity=_php_severity_for_mode(exposure_mode),
        instance_root=str(instance_root),
        component_name=candidate.component_name if candidate.scope == "component" else None,
        metadata=metadata,
        evidence=evidence,
    )


class WebExposureAnalyzer:
    """Проверяет и подтверждает web exposure файлов, существующих на диске."""

    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
        """Запускает v1-проверки с подтверждением и v2-probing для служебных PHP-файлов."""

        analyzer_cfg = _get_analyzer_cfg(ctx)
        findings: List[Finding] = []

        for inst in _iter_instances(result):
            cms_name = getattr(inst, "cms_name", None) or "CMS"
            prefix = str(cms_name).upper()

            inst_root = _normalize_instance_root(getattr(inst, "root_path", None))
            if inst_root is None:
                continue

            if not inst_root.exists() or not inst_root.is_dir():
                findings.append(
                    Finding(
                        id=f"{prefix}-WEB-EXPOSURE-INSTANCE-ROOT-INVALID",
                        kind="error",
                        message=f"Instance root path is not a directory: {inst_root}",
                        severity="low",
                        instance_root=str(inst_root),
                        metadata={"root_path": str(getattr(inst, 'root_path', ''))},
                    )
                )
                continue

            instance_findings: List[Finding] = []
            candidates = _collect_candidates(ctx, result, inst_root, analyzer_cfg)
            php_candidates = _collect_php_service_candidates(ctx, inst_root, inst, analyzer_cfg)

            # v1 создаёт finding только при подтверждённом совпадении с файлом на диске.
            for candidate in candidates:
                try:
                    local_size = int(candidate.file_path.stat().st_size)
                except Exception:
                    continue

                compare_limit = min(local_size, analyzer_cfg.max_compare_bytes)
                try:
                    local_bytes = _read_local_bytes(candidate.file_path, compare_limit)
                except Exception as exc:
                    logger.info(f"Failed to read candidate file {candidate.file_path}: {type(exc).__name__}: {exc}")
                    continue

                compare_as_binary = candidate.rule.binary or _looks_binary(local_bytes)
                response_limit = _response_read_limit(local_size, analyzer_cfg.max_compare_bytes, compare_as_binary)

                for url in candidate.urls:
                    try:
                        http_result = _request_url(
                            url=url,
                            timeout_seconds=analyzer_cfg.timeout_seconds,
                            follow_redirects=analyzer_cfg.follow_redirects,
                            response_limit=response_limit,
                        )
                    except Exception:
                        continue

                    if http_result.status_code != 200:
                        continue

                    compare_result = _compare_contents(
                        local_bytes=local_bytes,
                        response_body=http_result.body,
                        local_size=local_size,
                        max_compare_bytes=analyzer_cfg.max_compare_bytes,
                        binary=compare_as_binary,
                        response_truncated=http_result.truncated,
                    )
                    if not compare_result.matched:
                        continue

                    instance_findings.append(
                        Finding(
                            id=f"{prefix}-WEB-EXPOSURE-{candidate.rule.id_suffix}",
                            kind="web_exposure",
                            message=f"Verified web exposure of sensitive file: {candidate.relative_path}",
                            severity=candidate.rule.severity,
                            instance_root=str(inst_root),
                            component_name=None,
                            metadata={
                                "rule": candidate.rule.rule,
                                "relative_path": candidate.relative_path,
                                "url": url,
                                "status_code": http_result.status_code,
                                "content_type": http_result.content_type,
                                "local_size": local_size,
                                "response_bytes_read": len(http_result.body),
                                "response_content_length": http_result.content_length,
                                "match_type": compare_result.match_type,
                                "confidence": _confidence_for_match_type(compare_result.match_type),
                                "source": candidate.preferred_source(),
                                "sources": sorted(candidate.sources),
                                "file_kind": candidate.rule.file_kind,
                                "final_url": http_result.final_url,
                            },
                            evidence={
                                "path": str(candidate.file_path),
                                "matched_bytes": compare_result.matched_bytes,
                            },
                        )
                    )
                    break

            # v2 допускает более слабые сигналы и сохраняет самый сильный результат для файла.
            for candidate in php_candidates:
                try:
                    local_size = int(candidate.file_path.stat().st_size)
                except Exception:
                    continue

                compare_limit = min(local_size, analyzer_cfg.max_compare_bytes)
                try:
                    local_bytes = _read_local_bytes(candidate.file_path, compare_limit)
                except Exception as exc:
                    logger.info(f"Failed to read PHP candidate file {candidate.file_path}: {type(exc).__name__}: {exc}")
                    continue

                compare_as_binary = _looks_binary(local_bytes)
                response_limit = _response_read_limit(local_size, analyzer_cfg.max_compare_bytes, compare_as_binary)
                best_php_finding: Optional[Finding] = None
                best_rank = -1

                for url in candidate.urls:
                    try:
                        http_result = _request_url(
                            url=url,
                            timeout_seconds=analyzer_cfg.timeout_seconds,
                            follow_redirects=analyzer_cfg.follow_redirects,
                            response_limit=response_limit,
                        )
                    except Exception:
                        continue

                    if http_result.status_code == 404:
                        continue

                    if http_result.status_code == 200:
                        compare_result = _compare_contents(
                            local_bytes=local_bytes,
                            response_body=http_result.body,
                            local_size=local_size,
                            max_compare_bytes=analyzer_cfg.max_compare_bytes,
                            binary=compare_as_binary,
                            response_truncated=http_result.truncated,
                        )

                        if compare_result.matched:
                            best_php_finding = _build_php_service_finding(
                                prefix=prefix,
                                instance_root=inst_root,
                                candidate=candidate,
                                url=url,
                                http_result=http_result,
                                exposure_mode="source_exposed",
                                match_type=compare_result.match_type,
                                matched_bytes=compare_result.matched_bytes,
                            )
                            best_rank = 3
                            break

                        if not _should_emit_component_version_presence(candidate, analyzer_cfg):
                            continue

                        if best_rank < 2:
                            best_php_finding = _build_php_service_finding(
                                prefix=prefix,
                                instance_root=inst_root,
                                candidate=candidate,
                                url=url,
                                http_result=http_result,
                                exposure_mode="accessible",
                                match_type=None,
                                matched_bytes=0,
                            )
                            best_rank = 2
                        continue

                    if http_result.status_code in {401, 403}:
                        if not _should_emit_component_version_presence(candidate, analyzer_cfg):
                            continue
                        if (
                            candidate.scope == "root"
                            and not analyzer_cfg.emit_root_php_restricted_findings
                        ):
                            continue
                        if best_rank < 1:
                            best_php_finding = _build_php_service_finding(
                                prefix=prefix,
                                instance_root=inst_root,
                                candidate=candidate,
                                url=url,
                                http_result=http_result,
                                exposure_mode="restricted",
                                match_type=None,
                                matched_bytes=0,
                            )
                            best_rank = 1

                if best_php_finding is not None:
                    instance_findings.append(best_php_finding)

            findings.extend(instance_findings)

            if instance_findings:
                by_severity: Counter[str] = Counter()
                by_rule: Counter[str] = Counter()
                by_file_kind: Counter[str] = Counter()
                by_source: Counter[str] = Counter()
                by_exposure_mode: Counter[str] = Counter()
                by_scope: Counter[str] = Counter()
                by_php_file_type: Counter[str] = Counter()
                examples: List[Dict[str, str]] = []

                for item in instance_findings:
                    by_severity[item.severity] += 1
                    by_rule[str(item.metadata.get("rule", ""))] += 1
                    by_file_kind[str(item.metadata.get("file_kind", ""))] += 1
                    by_source[str(item.metadata.get("source", ""))] += 1
                    exposure_mode = str(item.metadata.get("exposure_mode", "") or "")
                    if exposure_mode:
                        by_exposure_mode[exposure_mode] += 1
                    scope = str(item.metadata.get("scope", "") or "")
                    if scope:
                        by_scope[scope] += 1
                    php_file_type = str(item.metadata.get("php_file_type", "") or "")
                    if php_file_type:
                        by_php_file_type[php_file_type] += 1
                    if len(examples) < analyzer_cfg.max_examples:
                        examples.append(_summary_example_from_finding(item))

                summary_severity = "high" if by_severity.get("high", 0) or by_severity.get("critical", 0) else "medium"
                summary_metadata: Dict[str, Any] = {
                    "count_total": len(instance_findings),
                    "by_severity": dict(by_severity.most_common()),
                    "by_rule": dict(by_rule.most_common()),
                    "by_file_kind": dict(by_file_kind.most_common()),
                    "by_source": dict(by_source.most_common()),
                    "examples": examples[: analyzer_cfg.max_examples],
                    "limits": {"max_examples": analyzer_cfg.max_examples},
                }
                if by_exposure_mode:
                    summary_metadata["by_exposure_mode"] = dict(by_exposure_mode.most_common())
                if by_scope:
                    summary_metadata["by_scope"] = dict(by_scope.most_common())
                if by_php_file_type:
                    summary_metadata["by_php_file_type"] = dict(by_php_file_type.most_common())
                findings.append(
                    Finding(
                        id=f"{prefix}-WEB-EXPOSURE-SUMMARY",
                        kind="web_exposure",
                        message=f"Web exposure summary for {cms_name}",
                        severity=summary_severity,
                        instance_root=str(inst_root),
                        metadata=summary_metadata,
                    )
                )

        return findings


def _request_url(
    *,
    url: str,
    timeout_seconds: float,
    follow_redirects: bool,
    response_limit: int,
) -> _HttpResult:
    """Запрашивает URL и возвращает ограниченный по размеру результат для анализа."""

    headers = {
        "User-Agent": "scanner-web-exposure/1.0",
        "Accept": "*/*",
        "Accept-Encoding": "identity",
    }
    request = urllib_request.Request(url, headers=headers, method="GET")
    opener = (
        urllib_request.build_opener()
        if follow_redirects
        else urllib_request.build_opener(_NoRedirectHandler())
    )

    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            return _read_http_result(response, max(response_limit, 1))
    except urllib_error.HTTPError as exc:
        return _HttpResult(
            status_code=int(exc.code or 0),
            content_type=str(exc.headers.get("Content-Type", "") or ""),
            content_length=_parse_content_length(exc.headers.get("Content-Length")),
            final_url=str(exc.geturl() or url),
            body=b"",
            truncated=False,
        )
    except (urllib_error.URLError, socket.timeout, TimeoutError, ssl.SSLError, ValueError) as exc:
        logger.info(f"Web exposure request failed for {url}: {type(exc).__name__}: {exc}")
        raise


__all__ = ["WebExposureAnalyzer"]

