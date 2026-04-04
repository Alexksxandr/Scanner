"""CMS-agnostic engine проверки file permissions с CMS-specific matcher-ами."""

from __future__ import annotations

import os
import stat
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import List

from analyzers.cms.resolver import resolve_cms_rules
from analyzers.common.component_resolution import component_metadata_payload, resolve_component_for_path
from analyzers.common.config import get_analyzer_config, get_bool, get_int, get_list, is_cms_extension_enabled
from analyzers.common.instance_iter import iter_instances
from analyzers.common.path_utils import normalize_instance_root, normalize_relative_path
from analyzers.common.summary import append_limited, compact_example, counter_to_dict
from core.context import ScanContext
from core.models import Finding, Instance, Result


@dataclass(frozen=True)
class _ScanLimits:
    """Лимиты summary, используемые permissions engine."""

    max_examples: int


@dataclass(frozen=True)
class _EngineConfig:
    """Нормализованный конфиг engine для сканирования permissions."""

    limits: _ScanLimits
    excluded_dirs: frozenset[str]


_DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset({".git", "__pycache__", ".venv", "venv"})


def _get_engine_config(ctx: ScanContext) -> _EngineConfig:
    """Читает engine-level конфиг и объединяет default/custom exclude-директории."""

    cfg = get_analyzer_config(ctx, "file_permissions")
    limits = _ScanLimits(max_examples=get_int(cfg, "max_examples", 20, min_value=1))

    use_default_excluded_dirs = get_bool(cfg, "use_default_exclude_directories", True)
    custom_excluded_dirs = frozenset(
        str(item).strip() for item in get_list(cfg, "exclude_directories", []) if str(item).strip()
    )
    excluded_dirs = custom_excluded_dirs
    if use_default_excluded_dirs:
        excluded_dirs = _DEFAULT_EXCLUDED_DIRS | custom_excluded_dirs

    return _EngineConfig(limits=limits, excluded_dirs=excluded_dirs)


def _exclude_dirnames(dirnames: list[str], excluded: frozenset[str]) -> None:
    """Исключает директории на месте во время обхода ``os.walk``."""

    dirnames[:] = [dirname for dirname in dirnames if dirname not in excluded]


def _permission_violations(mode: int, world_readable_severity: str) -> list[tuple[str, str, str]]:
    """Преобразует POSIX mode bits в нормализованные permission rule tuples."""

    violations: list[tuple[str, str, str]] = []
    if mode & stat.S_IWOTH:
        violations.append(("PERMISSIONS-WORLD-WRITABLE", "high", "world_writable"))
    if mode & stat.S_IWGRP:
        violations.append(("PERMISSIONS-GROUP-WRITABLE", "medium", "group_writable"))
    if mode & stat.S_IROTH:
        violations.append(("SENSITIVE-WORLD-READABLE", world_readable_severity, "world_readable"))
    return violations


def _message_for_rule(rule: str, rel_path: str) -> str:
    """Строит человекочитаемое сообщение для нормализованного permission rule."""

    if rule == "group_writable":
        return f"Sensitive file is group-writable: {rel_path}"
    if rule == "world_readable":
        return f"Sensitive file is world-readable: {rel_path}"
    if rule == "world_writable":
        return f"Sensitive file is world-writable: {rel_path}"
    return f"Sensitive file has unsafe permissions: {rel_path}"


def _build_findings_for_file(
    *,
    prefix: str,
    instance_root: Path,
    instance: Instance,
    full_path: Path,
    rel_path: str,
    file_kind: str,
    world_readable_severity: str,
    mode: int,
) -> list[Finding]:
    """Строит findings для одного чувствительного файла и добавляет component metadata."""

    findings: list[Finding] = []
    mode_octal = format(mode & 0o777, "03o")

    component = resolve_component_for_path(instance, full_path)
    component_payload = component_metadata_payload(component, instance_root=instance_root)

    for rule_suffix, severity, rule in _permission_violations(mode, world_readable_severity):
        metadata = {
            "relative_path": rel_path,
            "mode_octal": mode_octal,
            "rule": rule,
            "file_kind": file_kind,
        }
        if component_payload:
            metadata.update(component_payload)

        findings.append(
            Finding(
                id=f"{prefix}-{rule_suffix}",
                kind="misconfig",
                message=_message_for_rule(rule, rel_path),
                severity=severity,
                instance_root=str(instance_root),
                component_name=component_payload.get("component_name"),
                evidence={"path": str(full_path)},
                metadata=metadata,
            )
        )

    return findings


class FilePermissionsAnalyzer:
    """Проверяет права доступа у чувствительных файлов, выбранных CMS extension-ом."""

    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
        """Запускает permission checks для всех включённых CMS-инстансов."""

        engine_cfg = _get_engine_config(ctx)
        findings: List[Finding] = []

        for inst in iter_instances(result):
            cms_name = str(getattr(inst, "cms_name", "") or "").strip().lower()
            if not cms_name:
                continue
            if not is_cms_extension_enabled(ctx, "file_permissions", cms_name):
                continue

            rules_module = resolve_cms_rules(cms_name, "file_permissions")
            if rules_module is None:
                continue

            prefix = cms_name.upper()
            inst_root = normalize_instance_root(getattr(inst, "root_path", None))
            if inst_root is None:
                continue

            if not inst_root.exists() or not inst_root.is_dir():
                findings.append(
                    Finding(
                        id=f"{prefix}-PERMISSIONS-INSTANCE-ROOT-INVALID",
                        kind="error",
                        message=f"Instance root path is not a directory: {inst_root}",
                        severity="low",
                        instance_root=str(inst_root),
                        metadata={"root_path": str(getattr(inst, "root_path", ""))},
                    )
                )
                continue

            matcher = getattr(rules_module, "match_sensitive_file", None)
            if not callable(matcher):
                continue

            total_violations = 0
            by_severity: Counter[str] = Counter()
            by_rule: Counter[str] = Counter()
            by_file_kind: Counter[str] = Counter()
            examples: list[dict[str, str]] = []

            for dirpath, dirnames, filenames in os.walk(inst_root, topdown=True, followlinks=False):
                _exclude_dirnames(dirnames, engine_cfg.excluded_dirs)

                for filename in filenames:
                    full_path = Path(dirpath) / filename
                    rel_path = normalize_relative_path(full_path, inst_root)
                    if rel_path is None:
                        continue
                    matched = matcher(Path(rel_path))
                    if not matched:
                        continue

                    if full_path.is_symlink():
                        continue

                    try:
                        mode = full_path.stat().st_mode
                    except Exception:
                        continue

                    file_findings = _build_findings_for_file(
                        prefix=prefix,
                        instance_root=inst_root,
                        instance=inst,
                        full_path=full_path,
                        rel_path=rel_path,
                        file_kind=str(matched.get("file_kind", "")).strip() or "sensitive_file",
                        world_readable_severity=str(matched.get("world_readable_severity", "medium")).strip() or "medium",
                        mode=mode,
                    )

                    for item in file_findings:
                        total_violations += 1
                        by_severity[item.severity] += 1
                        by_rule[str(item.metadata.get("rule", ""))] += 1
                        by_file_kind[str(item.metadata.get("file_kind", ""))] += 1
                        # Примеры в summary специально держим компактными для читаемости отчёта.
                        append_limited(
                            examples,
                            compact_example(item.metadata, ["relative_path", "rule", "mode_octal", "file_kind"]),
                            engine_cfg.limits.max_examples,
                        )

                    findings.extend(file_findings)

            if total_violations > 0:
                findings.append(
                    Finding(
                        id=f"{prefix}-PERMISSIONS-SUMMARY",
                        kind="misconfig",
                        message=f"File permissions summary for {cms_name}",
                        severity="medium",
                        instance_root=str(inst_root),
                        metadata={
                            "is_summary": True,
                            "count_total": total_violations,
                            "by_severity": counter_to_dict(by_severity),
                            "by_rule": counter_to_dict(by_rule),
                            "by_file_kind": counter_to_dict(by_file_kind),
                            "examples": examples[: engine_cfg.limits.max_examples],
                            "limits": {"max_examples": engine_cfg.limits.max_examples},
                        },
                    )
                )

        return findings


__all__ = ["FilePermissionsAnalyzer"]
