"""CMS-agnostic web exposure engine с CMS-модулями правил и кандидатов."""

from __future__ import annotations

import logging
import socket
import ssl
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import ModuleType
from typing import Any, Optional
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from analyzers.cms.resolver import resolve_cms_rules
from analyzers.common.component_resolution import component_metadata_payload, resolve_component_for_path
from analyzers.common.config import get_analyzer_config, get_bool, get_float, get_int, get_list, is_cms_extension_enabled
from analyzers.common.instance_iter import iter_instances
from analyzers.common.path_utils import normalize_instance_root, normalize_relative_config_path
from analyzers.common.summary import append_limited, compact_example, counter_to_dict
from core.context import ScanContext
from core.filesystem import is_container_path, join_target_path, normalize_container_path, relpath_target
from core.models import Finding, Instance, Result

logger = logging.getLogger("analyzers.engines.web_exposure")

_DEFAULT_SCHEMES: tuple[str, ...] = ("http",)


@dataclass(frozen=True)
class _EngineConfig:
    """Нормализованные transport/compare-настройки на уровне engine."""

    timeout_seconds: float
    max_compare_bytes: int
    follow_redirects: bool
    schemes: tuple[str, ...]
    max_examples: int


@dataclass(frozen=True)
class _FileRule:
    """Нормализованное static-file правило exposure, возвращаемое CMS extension-ом."""

    rule: str
    id_suffix: str
    file_kind: str
    severity: str
    binary: bool


@dataclass
class _Candidate:
    """Static-like кандидат, который можно подтвердить сравнением содержимого."""

    instance_root: str
    file_path: Any
    relative_path: str
    rule: _FileRule
    sources: set[str] = field(default_factory=set)
    urls: list[str] = field(default_factory=list)

    def preferred_source(self) -> str:
        """Предпочитает источник suspicious finding перед default-path источником."""

        if "suspicious_finding" in self.sources:
            return "suspicious_finding"
        return "default_path"


@dataclass
class _ServiceCandidate:
    """Service-like PHP-кандидат для HTTP probing, поставляемый CMS extension-ом."""

    instance_root: str
    file_path: Any
    relative_path: str
    scope: str
    php_file_type: str
    file_kind: str
    source: str
    urls: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _HttpResult:
    """Ограниченный HTTP response payload, используемый при анализе exposure."""

    status_code: int
    content_type: str
    content_length: Optional[int]
    final_url: str
    body: bytes
    truncated: bool


@dataclass(frozen=True)
class _CompareResult:
    """Результат сравнения локального и удалённого содержимого для кандидата."""

    matched: bool
    match_type: Optional[str]
    matched_bytes: int


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Возвращает redirect-ответы как есть, если engine не должен их follow-ить."""

    def _return_response_without_redirect(self, req, fp, code, msg, headers):  # type: ignore[no-untyped-def]
        return fp

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None

    http_error_301 = _return_response_without_redirect
    http_error_302 = _return_response_without_redirect
    http_error_303 = _return_response_without_redirect
    http_error_307 = _return_response_without_redirect
    http_error_308 = _return_response_without_redirect


def _get_engine_config(ctx: ScanContext) -> _EngineConfig:
    """Читает engine-level web transport-настройки из конфига."""

    cfg = get_analyzer_config(ctx, "web_exposure")

    schemes: list[str] = []
    seen_schemes: set[str] = set()
    for item in get_list(cfg, "schemes", list(_DEFAULT_SCHEMES)):
        scheme = str(item).strip().lower()
        if not scheme or scheme in seen_schemes or scheme not in {"http", "https"}:
            continue
        seen_schemes.add(scheme)
        schemes.append(scheme)
    if not schemes:
        schemes = list(_DEFAULT_SCHEMES)

    return _EngineConfig(
        timeout_seconds=get_float(cfg, "timeout_seconds", 5.0, min_value=0.001),
        max_compare_bytes=get_int(cfg, "max_compare_bytes", 65536, min_value=1),
        follow_redirects=get_bool(cfg, "follow_redirects", False),
        schemes=tuple(schemes),
        max_examples=get_int(cfg, "max_examples", 10, min_value=1),
    )


def _rule_from_payload(payload: Any) -> Optional[_FileRule]:
    """Преобразует payload CMS rules в валидированный внутренний rule-объект."""

    if not isinstance(payload, dict):
        return None

    rule = str(payload.get("rule", "")).strip()
    id_suffix = str(payload.get("id_suffix", "")).strip()
    file_kind = str(payload.get("file_kind", "")).strip()
    severity = str(payload.get("severity", "")).strip()
    if not rule or not id_suffix or not file_kind or not severity:
        return None

    return _FileRule(
        rule=rule,
        id_suffix=id_suffix,
        file_kind=file_kind,
        severity=severity,
        binary=bool(payload.get("binary", False)),
    )


def _host_parts(host: str) -> tuple[str, str]:
    """Разбивает ``ctx.host`` на netloc и опциональный base path."""

    raw = str(host or "").strip()
    if not raw:
        return "", ""

    candidate = raw if "://" in raw else f"//{raw}"
    parsed = urllib_parse.urlsplit(candidate)
    netloc = parsed.netloc or parsed.path
    base_path = parsed.path if parsed.netloc else ""
    return netloc.strip(), base_path.strip("/")


def _build_url(host: str, scheme: str, rel_path: str) -> Optional[str]:
    """Строит candidate URL из host, scheme и нормализованного относительного пути."""

    netloc, base_path = _host_parts(host)
    if not netloc:
        return None

    rel_posix = rel_path.replace("\\", "/").strip("/")
    encoded_base = urllib_parse.quote(base_path, safe="/") if base_path else ""
    encoded_rel = urllib_parse.quote(rel_posix, safe="/")

    parts: list[str] = []
    if encoded_base:
        parts.append(encoded_base)
    if encoded_rel:
        parts.append(encoded_rel)

    path = "/" + "/".join(parts)
    return urllib_parse.urlunsplit((scheme, netloc, path, "", ""))


def _read_http_result(response: Any, body_limit: int) -> _HttpResult:
    """Читает ограниченное тело HTTP-ответа вместе с ключевой metadata."""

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
    """Преобразует ``Content-Length`` в неотрицательное целое, если это возможно."""

    if value is None:
        return None
    try:
        parsed = int(str(value).strip())
    except Exception:
        return None
    return parsed if parsed >= 0 else None


def _read_target_bytes(ctx: ScanContext, path: Any, max_bytes: int) -> bytes:
    """Читает не более ``max_bytes`` байт из target filesystem."""

    if ctx.fs is None:
        return b""
    return ctx.fs.read_bytes(str(path), max_bytes=max_bytes)


def _normalize_text_content(data: bytes) -> bytes:
    """Применяет лёгкую нормализацию текста перед небинарным сравнением."""

    normalized = data.replace(b"\r\n", b"\n")
    if normalized.endswith(b"\n"):
        normalized = normalized[:-1]
    return normalized


def _looks_binary(sample: bytes) -> bool:
    """Считает содержимое бинарным, если в нём встречается NUL-байт."""

    return b"\x00" in sample


def _confidence_for_match_type(match_type: Optional[str]) -> str:
    """Преобразует силу совпадения содержимого в confidence для отчёта."""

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
    """Сравнивает локальное и удалённое содержимое как exact или prefix match."""

    exact = local_size <= max_compare_bytes

    if binary:
        if exact:
            matched = not response_truncated and local_bytes == response_body
            return _CompareResult(
                matched=matched,
                match_type="exact" if matched else None,
                matched_bytes=len(local_bytes) if matched else 0,
            )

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
    """Выбирает лимит чтения response body, достаточный для следующего шага сравнения."""

    if binary:
        if local_size <= max_compare_bytes:
            return max(local_size, 1)
        return max(max_compare_bytes, 1)

    if local_size <= max_compare_bytes:
        return max(local_size * 2, 1)
    return max(max_compare_bytes * 2, 1)


def _candidate_key(instance_root: str, file_path: Any) -> str:
    """Строит стабильный ключ дедупликации для candidate file path."""

    if isinstance(file_path, Path):
        try:
            return f"{instance_root}|{file_path.resolve(strict=False)}"
        except Exception:
            return f"{instance_root}|{file_path}"
    return f"{instance_root}|{file_path}"


def _candidate_url_key(candidate: _Candidate, url: str) -> str:
    """Строит ключ дедупликации для URL статического кандидата."""

    return f"{candidate.instance_root}|{candidate.file_path}|{url}"


def _service_candidate_url_key(candidate: _ServiceCandidate, url: str) -> str:
    """Строит ключ дедупликации для URL service-кандидата."""

    return f"{candidate.instance_root}|{candidate.file_path}|{url}"


def _component_payload(instance: Instance, instance_root: Any, file_path: Any) -> dict[str, Any]:
    """Разрешает привязку к компоненту для candidate file path."""

    component = resolve_component_for_path(instance, file_path)
    return component_metadata_payload(component, instance_root=instance_root)


def _verified_static_finding(
    *,
    prefix: str,
    instance_root: Any,
    instance: Instance,
    candidate: _Candidate,
    url: str,
    http_result: _HttpResult,
    compare_result: _CompareResult,
    local_size: int,
) -> Finding:
    """Строит подтверждённый finding о web exposure статического файла."""

    component_payload = _component_payload(instance, instance_root, candidate.file_path)
    metadata: dict[str, Any] = {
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
    }
    if component_payload:
        metadata.update(component_payload)

    return Finding(
        id=f"{prefix}-WEB-EXPOSURE-{candidate.rule.id_suffix}",
        kind="web_exposure",
        message=f"Verified web exposure of sensitive file: {candidate.relative_path}",
        severity=candidate.rule.severity,
        instance_root=str(instance_root),
        component_name=component_payload.get("component_name"),
        metadata=metadata,
        evidence={
            "path": str(candidate.file_path),
            "matched_bytes": compare_result.matched_bytes,
        },
    )


def _instance_root_value(raw_root: Any) -> str | None:
    raw = str(raw_root or "").strip()
    if not raw:
        return None
    if is_container_path(raw):
        return normalize_container_path(raw)
    normalized = normalize_instance_root(raw)
    return str(normalized) if normalized is not None else None


def _target_file_path(inst_root: str, raw_path: Any) -> str:
    raw = str(raw_path or "").strip()
    if not raw:
        return inst_root
    if is_container_path(inst_root):
        if is_container_path(raw):
            return normalize_container_path(raw)
        return join_target_path(inst_root, *PurePosixPath(raw.replace("\\", "/")).parts)

    path = Path(raw).expanduser()
    if path.is_absolute():
        return str(path)
    return str(Path(inst_root).joinpath(*PurePosixPath(raw.replace("\\", "/")).parts))


def _relative_to_instance(file_path: Any, inst_root: str) -> str:
    return normalize_relative_config_path(relpath_target(file_path, inst_root) or "")


def _has_explicit_web_host(ctx: ScanContext) -> bool:
    if str(getattr(ctx, "target_mode", "local") or "local") != "container":
        return True

    metadata = getattr(ctx, "target_metadata", None)
    if not isinstance(metadata, dict):
        return True

    if metadata.get("host_provided") is True:
        return True
    if metadata.get("host_provided") is False:
        return False

    container_name = str(metadata.get("container_name", "") or "").strip()
    host = str(getattr(ctx, "host", "") or "").strip()
    return bool(host and host != container_name)


def _collect_static_candidates(
    ctx: ScanContext,
    result: Result,
    inst_root: str,
    engine_cfg: _EngineConfig,
    rules_module: ModuleType,
) -> list[_Candidate]:
    """Собирает static-like кандидатов из suspicious findings и CMS default paths."""

    candidates: dict[str, _Candidate] = {}
    suspicious_rule_builder = getattr(rules_module, "rule_from_suspicious_finding", None)
    classifier = getattr(rules_module, "classify_relative_path", None)

    for finding in result.findings or []:
        if getattr(finding, "kind", "") != "suspicious":
            continue

        finding_root = _instance_root_value(getattr(finding, "instance_root", None))
        if finding_root != inst_root:
            continue

        evidence = getattr(finding, "evidence", {}) or {}
        raw_path = evidence.get("path")
        if not raw_path:
            continue

        file_path = _target_file_path(inst_root, raw_path)

        metadata = getattr(finding, "metadata", {}) or {}
        rel_path = normalize_relative_config_path(metadata.get("relative_path", ""))
        if not rel_path:
            rel_path = _relative_to_instance(file_path, inst_root)
        if not rel_path:
            continue
        if ctx.fs is None or not ctx.fs.is_file(str(file_path)):
            continue

        rule = None
        if callable(suspicious_rule_builder):
            rule = _rule_from_payload(suspicious_rule_builder(finding, rel_path))
        if rule is None and callable(classifier):
            rule = _rule_from_payload(classifier(rel_path))
        if rule is None:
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

    default_paths_getter = getattr(rules_module, "get_default_paths", None)
    raw_default_paths = default_paths_getter(ctx) if callable(default_paths_getter) else []
    seen_default_paths: set[str] = set()
    for item in raw_default_paths or []:
        rel_path = normalize_relative_config_path(item)
        if not rel_path or rel_path in seen_default_paths:
            continue
        seen_default_paths.add(rel_path)

        file_path = join_target_path(inst_root, *PurePosixPath(rel_path).parts)
        if ctx.fs is None or not ctx.fs.is_file(str(file_path)):
            continue
        if not callable(classifier):
            continue

        rule = _rule_from_payload(classifier(rel_path))
        if rule is None:
            continue

        key = _candidate_key(str(inst_root), file_path)
        candidate = candidates.get(key)
        if candidate is None:
            candidate = _Candidate(
                instance_root=str(inst_root),
                file_path=file_path,
                relative_path=rel_path,
                rule=rule,
            )
            candidates[key] = candidate
        candidate.sources.add("default_path")

    seen_urls: set[str] = set()
    for candidate in candidates.values():
        for scheme in engine_cfg.schemes:
            url = _build_url(ctx.host, scheme, candidate.relative_path)
            if not url:
                continue
            url_key = _candidate_url_key(candidate, url)
            if url_key in seen_urls:
                continue
            seen_urls.add(url_key)
            candidate.urls.append(url)

    return list(candidates.values())


def _collect_service_candidates(
    ctx: ScanContext,
    inst: Instance,
    inst_root: str,
    engine_cfg: _EngineConfig,
    rules_module: ModuleType,
) -> list[_ServiceCandidate]:
    """Собирает service-кандидатов от CMS extension-а и добавляет probe URL-ы."""

    builder = getattr(rules_module, "iter_service_candidate_specs", None)
    if not callable(builder):
        return []

    candidates: dict[str, _ServiceCandidate] = {}
    try:
        raw_specs = builder(inst, inst_root, ctx)
    except TypeError:
        raw_specs = builder(inst, Path(inst_root)) if not is_container_path(inst_root) else []

    for spec in raw_specs or []:
        if not isinstance(spec, dict):
            continue
        raw_file_path = spec.get("file_path")
        if raw_file_path is None:
            continue

        file_path = _target_file_path(inst_root, raw_file_path)

        rel_path = normalize_relative_config_path(spec.get("relative_path", ""))
        if not rel_path:
            rel_path = _relative_to_instance(file_path, inst_root)
        if not rel_path:
            continue
        if ctx.fs is None or not ctx.fs.is_file(str(file_path)):
            continue

        scope = str(spec.get("scope", "")).strip() or "root"
        php_file_type = str(spec.get("php_file_type", "")).strip()
        file_kind = str(spec.get("file_kind", "")).strip()
        if not php_file_type or not file_kind:
            continue

        key = _candidate_key(str(inst_root), file_path)
        item = candidates.get(key)
        if item is None:
            item = _ServiceCandidate(
                instance_root=str(inst_root),
                file_path=file_path,
                relative_path=rel_path,
                scope=scope,
                php_file_type=php_file_type,
                file_kind=file_kind,
                source=str(spec.get("source", "")).strip() or (
                    "component_candidate" if scope == "component" else "root_candidate"
                ),
            )
            candidates[key] = item

    seen_urls: set[str] = set()
    for candidate in candidates.values():
        for scheme in engine_cfg.schemes:
            url = _build_url(ctx.host, scheme, candidate.relative_path)
            if not url:
                continue
            url_key = _service_candidate_url_key(candidate, url)
            if url_key in seen_urls:
                continue
            seen_urls.add(url_key)
            candidate.urls.append(url)

    return list(candidates.values())


def _summary_example_from_finding(finding: Finding) -> dict[str, str]:
    """Достаёт компактный пример для summary из web exposure finding."""

    return compact_example(
        finding.metadata,
        ["relative_path", "url", "rule", "match_type", "exposure_mode", "scope", "source"],
    )


class WebExposureAnalyzer:
    """Проверяет web exposure локальных файлов, используя CMS extensions для семантики."""

    def run(self, ctx: ScanContext, result: Result) -> list[Finding]:
        """Запускает web exposure checks для каждого включённого CMS-инстанса."""

        if not _has_explicit_web_host(ctx):
            logger.info("Skipping web exposure in container mode because --host was not provided")
            return []

        engine_cfg = _get_engine_config(ctx)
        findings: list[Finding] = []

        for inst in iter_instances(result):
            cms_name = str(getattr(inst, "cms_name", "") or "").strip().lower()
            if not cms_name:
                continue
            if not is_cms_extension_enabled(ctx, "web_exposure", cms_name):
                continue
            if ctx.fs is None:
                continue

            rules_module = resolve_cms_rules(cms_name, "web_exposure")
            if rules_module is None:
                continue

            prefix = cms_name.upper()
            inst_root = _instance_root_value(getattr(inst, "root_path", None))
            if inst_root is None:
                continue

            if not ctx.fs.is_dir(inst_root):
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

            instance_findings: list[Finding] = []
            candidates = _collect_static_candidates(ctx, result, inst_root, engine_cfg, rules_module)
            service_candidates = _collect_service_candidates(ctx, inst, inst_root, engine_cfg, rules_module)

            for candidate in candidates:
                local_size = ctx.fs.stat_size(str(candidate.file_path))
                if local_size is None:
                    continue

                compare_limit = min(local_size, engine_cfg.max_compare_bytes)
                try:
                    local_bytes = _read_target_bytes(ctx, candidate.file_path, compare_limit)
                except Exception as exc:
                    logger.info(
                        f"Failed to read candidate file {candidate.file_path}: {type(exc).__name__}: {exc}"
                    )
                    continue

                compare_as_binary = candidate.rule.binary or _looks_binary(local_bytes)
                response_limit = _response_read_limit(local_size, engine_cfg.max_compare_bytes, compare_as_binary)

                for url in candidate.urls:
                    try:
                        http_result = _request_url(
                            url=url,
                            timeout_seconds=engine_cfg.timeout_seconds,
                            follow_redirects=engine_cfg.follow_redirects,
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
                        max_compare_bytes=engine_cfg.max_compare_bytes,
                        binary=compare_as_binary,
                        response_truncated=http_result.truncated,
                    )
                    if not compare_result.matched:
                        continue

                    instance_findings.append(
                        _verified_static_finding(
                            prefix=prefix,
                            instance_root=inst_root,
                            instance=inst,
                            candidate=candidate,
                            url=url,
                            http_result=http_result,
                            compare_result=compare_result,
                            local_size=local_size,
                        )
                    )
                    break

            build_service_finding = getattr(rules_module, "build_service_finding", None)
            emit_accessible = getattr(rules_module, "should_emit_accessible", None)
            emit_restricted = getattr(rules_module, "should_emit_restricted", None)
            if not callable(build_service_finding):
                build_service_finding = None

            for candidate in service_candidates:
                local_size = ctx.fs.stat_size(str(candidate.file_path))
                if local_size is None:
                    continue

                compare_limit = min(local_size, engine_cfg.max_compare_bytes)
                try:
                    local_bytes = _read_target_bytes(ctx, candidate.file_path, compare_limit)
                except Exception as exc:
                    logger.info(
                        f"Failed to read PHP candidate file {candidate.file_path}: {type(exc).__name__}: {exc}"
                    )
                    continue

                component_payload = _component_payload(inst, inst_root, candidate.file_path)
                compare_as_binary = _looks_binary(local_bytes)
                response_limit = _response_read_limit(local_size, engine_cfg.max_compare_bytes, compare_as_binary)
                best_finding: Optional[Finding] = None
                best_rank = -1

                for url in candidate.urls:
                    try:
                        http_result = _request_url(
                            url=url,
                            timeout_seconds=engine_cfg.timeout_seconds,
                            follow_redirects=engine_cfg.follow_redirects,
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
                            max_compare_bytes=engine_cfg.max_compare_bytes,
                            binary=compare_as_binary,
                            response_truncated=http_result.truncated,
                        )

                        if compare_result.matched and build_service_finding is not None:
                            best_finding = build_service_finding(
                                prefix=prefix,
                                instance_root=inst_root,
                                candidate=candidate,
                                url=url,
                                http_result=http_result,
                                exposure_mode="source_exposed",
                                match_type=compare_result.match_type,
                                matched_bytes=compare_result.matched_bytes,
                                component_payload=component_payload,
                            )
                            best_rank = 3
                            break

                        if candidate.scope != "component":
                            continue
                        if not callable(emit_accessible) or not emit_accessible(ctx, candidate):
                            continue

                        # Для service-like PHP-файлов сохраняем самый сильный сигнал, кроме source exposure.
                        if best_rank < 2 and build_service_finding is not None:
                            best_finding = build_service_finding(
                                prefix=prefix,
                                instance_root=inst_root,
                                candidate=candidate,
                                url=url,
                                http_result=http_result,
                                exposure_mode="accessible",
                                match_type=None,
                                matched_bytes=0,
                                component_payload=component_payload,
                            )
                            best_rank = 2
                        continue

                    if http_result.status_code in {401, 403}:
                        if candidate.scope != "component":
                            continue
                        if not callable(emit_restricted) or not emit_restricted(ctx, candidate):
                            continue
                        if best_rank < 1 and build_service_finding is not None:
                            best_finding = build_service_finding(
                                prefix=prefix,
                                instance_root=inst_root,
                                candidate=candidate,
                                url=url,
                                http_result=http_result,
                                exposure_mode="restricted",
                                match_type=None,
                                matched_bytes=0,
                                component_payload=component_payload,
                            )
                            best_rank = 1

                if best_finding is not None:
                    instance_findings.append(best_finding)

            findings.extend(instance_findings)

            if instance_findings:
                by_severity: Counter[str] = Counter()
                by_rule: Counter[str] = Counter()
                by_file_kind: Counter[str] = Counter()
                by_source: Counter[str] = Counter()
                by_exposure_mode: Counter[str] = Counter()
                by_scope: Counter[str] = Counter()
                by_php_file_type: Counter[str] = Counter()
                examples: list[dict[str, str]] = []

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

                    append_limited(examples, _summary_example_from_finding(item), engine_cfg.max_examples)

                summary_severity = (
                    "high"
                    if by_severity.get("high", 0) or by_severity.get("critical", 0)
                    else "medium"
                )
                summary_metadata: dict[str, Any] = {
                    "is_summary": True,
                    "count_total": len(instance_findings),
                    "by_severity": counter_to_dict(by_severity),
                    "by_rule": counter_to_dict(by_rule),
                    "by_file_kind": counter_to_dict(by_file_kind),
                    "by_source": counter_to_dict(by_source),
                    "examples": examples[: engine_cfg.max_examples],
                    "limits": {"max_examples": engine_cfg.max_examples},
                }
                if by_exposure_mode:
                    summary_metadata["by_exposure_mode"] = counter_to_dict(by_exposure_mode)
                if by_scope:
                    summary_metadata["by_scope"] = counter_to_dict(by_scope)
                if by_php_file_type:
                    summary_metadata["by_php_file_type"] = counter_to_dict(by_php_file_type)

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
    """Запрашивает URL и возвращает ограниченный ответ, пригодный для анализа."""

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
