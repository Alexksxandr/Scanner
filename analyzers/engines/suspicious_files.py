"""CMS-agnostic engine поиска suspicious files с подключаемыми CMS rules."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, List

from analyzers.cms.resolver import resolve_cms_rules
from analyzers.common.component_resolution import component_metadata_payload, resolve_component_for_path
from analyzers.common.config import get_analyzer_config, get_bool, get_int, get_list, is_cms_extension_enabled
from analyzers.common.instance_iter import iter_instances
from analyzers.common.path_utils import top_dir
from analyzers.common.summary import append_limited, counter_to_dict
from core.context import ScanContext
from core.filesystem import join_target_path, relpath_target
from core.models import Finding, Instance, Result


@dataclass(frozen=True)
class _ScanLimits:
    """Лимиты summary, вынесенные отдельно от finding metadata."""

    max_examples: int
    max_top_file_kinds: int
    max_top_directories: int


@dataclass(frozen=True)
class _EngineConfig:
    """Нормализованный конфиг engine для suspicious files analyzer-а."""

    limits: _ScanLimits
    excluded_dirs: frozenset[str]


_DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset({".git", "__pycache__", ".venv", "venv"})


def _get_engine_config(ctx: ScanContext) -> _EngineConfig:
    """Читает engine-level конфиг и объединяет default/custom exclude-директории."""

    cfg = get_analyzer_config(ctx, "suspicious_files")
    limits = _ScanLimits(
        max_examples=get_int(cfg, "max_examples", 20, min_value=1),
        max_top_file_kinds=get_int(cfg, "max_top_file_kinds", 10, min_value=1),
        max_top_directories=get_int(cfg, "max_top_directories", 10, min_value=1),
    )

    use_default_excluded_dirs = get_bool(cfg, "use_default_exclude_directories", True)
    custom_excluded_dirs = frozenset(
        str(item).strip() for item in get_list(cfg, "exclude_directories", []) if str(item).strip()
    )
    excluded_dirs = custom_excluded_dirs
    if use_default_excluded_dirs:
        excluded_dirs = _DEFAULT_EXCLUDED_DIRS | custom_excluded_dirs

    return _EngineConfig(limits=limits, excluded_dirs=excluded_dirs)


def _exclude_dirnames(dirnames: list[str], excluded: frozenset[str]) -> None:
    """Исключает директории на месте для ``os.walk(..., topdown=True)``."""

    dirnames[:] = [dirname for dirname in dirnames if dirname not in excluded]


def _path_key(path: Any) -> str:
    """Возвращает стабильный ключ дедупликации для просканированного пути."""

    if isinstance(path, Path):
        try:
            return str(path.resolve(strict=False))
        except Exception:
            return str(path)
    return str(path)


def _build_file_finding(
    *,
    prefix: str,
    instance_root: Any,
    instance: Instance,
    full_path: Any,
    rel_path: str,
    filename: str,
    match: dict[str, Any],
    rules_module: ModuleType,
) -> Finding:
    """Строит suspicious finding и добавляет metadata компонента, если она есть."""

    rule_suffix = str(match.get("rule_suffix", "")).strip()
    severity = str(match.get("severity", "medium")).strip() or "medium"

    metadata_builder = getattr(rules_module, "build_finding_metadata", None)
    metadata = (
        metadata_builder(rule_suffix, rel_path)
        if callable(metadata_builder)
        else {"relative_path": rel_path}
    )

    component = resolve_component_for_path(instance, full_path)
    component_payload = component_metadata_payload(component, instance_root=instance_root)
    if component_payload:
        metadata.update(component_payload)

    return Finding(
        id=f"{prefix}-{rule_suffix}",
        kind="suspicious",
        message=str(match.get("message") or f"Suspicious file found: {filename}"),
        severity=severity,
        instance_root=str(instance_root),
        component_name=component_payload.get("component_name"),
        metadata=metadata,
        evidence={"path": _path_key(full_path)},
    )


class SuspiciousFilesAnalyzer:
    """Обходит файлы инстанса и делегирует CMS-specific классификацию rules-модулю."""

    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
        """Запускает suspicious files engine для всех включённых CMS-инстансов."""

        engine_cfg = _get_engine_config(ctx)
        limits = engine_cfg.limits
        findings: List[Finding] = []

        for inst in iter_instances(result):
            cms_name = str(getattr(inst, "cms_name", "") or "").strip().lower()
            if not cms_name:
                continue
            if not is_cms_extension_enabled(ctx, "suspicious_files", cms_name):
                continue

            rules_module = resolve_cms_rules(cms_name, "suspicious_files")
            if rules_module is None:
                continue

            prefix = cms_name.upper()
            inst_root_raw = str(getattr(inst, "root_path", "") or "").strip()
            if not inst_root_raw:
                continue

            if ctx.fs is None or not ctx.fs.is_dir(inst_root_raw):
                findings.append(
                    Finding(
                        id=f"{prefix}-SUSPICIOUS-INSTANCE-ROOT-INVALID",
                        kind="error",
                        message=f"Instance root path is not a directory: {inst_root_raw}",
                        severity="low",
                        instance_root=inst_root_raw,
                        metadata={"root_path": str(getattr(inst, "root_path", ""))},
                    )
                )
                continue

            seen_paths: set[str] = set()
            git_dir = join_target_path(inst_root_raw, ".git")
            if ctx.fs.is_dir(git_dir):
                findings.append(
                    Finding(
                        id=f"{prefix}-SUSPICIOUS-GIT-DIR",
                        kind="suspicious",
                        message="Suspicious directory found: .git",
                        severity="medium",
                        instance_root=inst_root_raw,
                        metadata={
                            "rule": "git_dir",
                            "file_kind": "git_dir",
                            "relative_path": ".git",
                        },
                        evidence={"path": str(git_dir)},
                    )
                )

            summary_total = 0
            by_file_kind: Counter[str] = Counter()
            by_topdir: Counter[str] = Counter()
            examples: list[str] = []

            def record_summary_entry(rel_path: str, file_kind: str) -> None:
                """Добавляет suspicious file в summary-агрегацию instance."""

                nonlocal summary_total
                summary_total += 1
                by_file_kind[file_kind or "<unknown>"] += 1
                by_topdir[top_dir(rel_path)] += 1
                append_limited(examples, rel_path, limits.max_examples)

            if ctx.fs.is_dir(git_dir):
                record_summary_entry(".git", "git_dir")

            for entry in ctx.fs.walk(inst_root_raw, excluded_dirs=engine_cfg.excluded_dirs):
                for filename in entry.filenames:
                    full_path = join_target_path(entry.dirpath, filename)
                    path_key = _path_key(full_path)
                    if path_key in seen_paths:
                        continue

                    rel_path = relpath_target(full_path, inst_root_raw)
                    if rel_path is None:
                        continue

                    critical = getattr(rules_module, "critical_match", lambda *_args: None)(filename, rel_path)
                    if critical:
                        seen_paths.add(path_key)
                        finding = _build_file_finding(
                            prefix=prefix,
                            instance_root=inst_root_raw,
                            instance=inst,
                            full_path=full_path,
                            rel_path=rel_path,
                            filename=filename,
                            match=critical,
                            rules_module=rules_module,
                        )
                        record_summary_entry(rel_path, str(finding.metadata.get("file_kind", "")))
                        findings.append(finding)
                        continue

                    sql_like = getattr(rules_module, "sql_like_critical_match", lambda *_args: None)(
                        filename,
                        rel_path,
                    )
                    if sql_like:
                        seen_paths.add(path_key)
                        finding = _build_file_finding(
                            prefix=prefix,
                            instance_root=inst_root_raw,
                            instance=inst,
                            full_path=full_path,
                            rel_path=rel_path,
                            filename=filename,
                            match=sql_like,
                            rules_module=rules_module,
                        )
                        record_summary_entry(rel_path, str(finding.metadata.get("file_kind", "")))
                        findings.append(finding)
                        continue

                    bulk = getattr(rules_module, "bulk_match", lambda *_args: None)(filename, rel_path)
                    if not bulk:
                        continue

                    ignore_by_path = getattr(rules_module, "ignore_bulk_by_path", lambda *_args: False)
                    if ignore_by_path(rel_path):
                        continue

                    # Bulk-находки создаются по одной, но параллельно агрегируются в summary-статистику.
                    seen_paths.add(path_key)
                    finding = _build_file_finding(
                        prefix=prefix,
                        instance_root=inst_root_raw,
                        instance=inst,
                        full_path=full_path,
                        rel_path=rel_path,
                        filename=filename,
                        match=bulk,
                        rules_module=rules_module,
                    )
                    record_summary_entry(rel_path, str(finding.metadata.get("file_kind", "")))
                    findings.append(finding)

            if summary_total > 0:
                findings.append(
                    Finding(
                        id=f"{prefix}-SUSPICIOUS-FILES-SUMMARY",
                        kind="suspicious",
                        message=f"Suspicious files summary for {cms_name}",
                        severity="medium",
                        instance_root=inst_root_raw,
                        metadata={
                            "is_summary": True,
                            "count_total": summary_total,
                            "by_file_kind": counter_to_dict(by_file_kind, limits.max_top_file_kinds),
                            "top_directories": counter_to_dict(by_topdir, limits.max_top_directories),
                            "examples": examples[: limits.max_examples],
                            "limits": {"max_examples": limits.max_examples},
                        },
                    )
                )

        return findings


__all__ = ["SuspiciousFilesAnalyzer"]
