from __future__ import annotations

import os
import stat
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.context import ScanContext
from core.models import Finding, Result

@dataclass(frozen=True)
class _ScanLimits:
    max_examples: int


@dataclass(frozen=True)
class _AnalyzerConfig:
    limits: _ScanLimits
    excluded_dirs: frozenset[str]


_DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset({".git", "__pycache__", ".venv", "venv"})


PUBLIC_CA_BUNDLE_PEM_NAMES = {
    "cacert.pem",
    "cacerts.pem",
    "ca-bundle.pem",
    "ca_bundle.pem",
    "cabundle.pem",
}


def _get_analyzer_cfg(ctx: ScanContext) -> _AnalyzerConfig:
    cfg: Dict[str, Any] = {}
    if isinstance(ctx.config, dict):
        cfg = (ctx.config.get("analyzers", {}) or {}).get("file_permissions", {}) or {}

    def _int(key: str, default: int) -> int:
        try:
            return int(cfg.get(key, default))
        except Exception:
            return default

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

    limits = _ScanLimits(max_examples=_int("max_examples", 20))

    use_default_excluded_dirs = _bool("use_default_exclude_directories", True)

    raw_excluded_dirs = cfg.get("exclude_directories", [])
    if not isinstance(raw_excluded_dirs, list):
        raw_excluded_dirs = []

    custom_excluded_dirs = frozenset(
        str(item).strip() for item in raw_excluded_dirs if str(item).strip()
    )

    excluded_dirs = custom_excluded_dirs
    if use_default_excluded_dirs:
        excluded_dirs = _DEFAULT_EXCLUDED_DIRS | custom_excluded_dirs

    return _AnalyzerConfig(limits=limits, excluded_dirs=excluded_dirs)


def _iter_instances(result: Result) -> Iterable[object]:
    """Единообразно обходит все CMS instance-ы из результата сканирования."""
    for instances in (result.cms_data or {}).values():
        if not instances:
            continue
        for inst in instances:
            yield inst


def _safe_relpath(path: Path, root: Path) -> str:
    """Возвращает путь относительно instance root с безопасным fallback."""
    try:
        return str(path.relative_to(root))
    except Exception:
        return str(path)


def _match_sensitive_file(rel_path: Path) -> Optional[Tuple[str, str]]:
    """Определяет, относится ли файл к чувствительным, и его policy для world-readable.

    Возвращает:
    - file_kind для metadata
    - severity для правила world_readable
    """
    n = rel_path.name.lower()

    if n == "config.php" and len(rel_path.parts) == 1:
        return ("config", "medium")
    if n == ".env" or n.startswith(".env."):
        return ("env", "high")
    if n.endswith(".key"):
        return ("key", "high")
    if n.endswith(".pem") and n not in PUBLIC_CA_BUNDLE_PEM_NAMES:
        return ("pem", "high")
    if n.endswith(".p12"):
        return ("pkcs12", "high")
    if n.endswith(".jks"):
        return ("keystore", "high")
    if n in {"id_rsa", "id_dsa"}:
        return ("private_key", "high")

    return None


def _permission_violations(mode: int, world_readable_severity: str) -> List[Tuple[str, str, str]]:
    """Преобразует POSIX mode в список нарушенных permission-правил."""
    violations: List[Tuple[str, str, str]] = []

    if mode & stat.S_IWOTH:
        violations.append(("PERMISSIONS-WORLD-WRITABLE", "high", "world_writable"))
    if mode & stat.S_IWGRP:
        violations.append(("PERMISSIONS-GROUP-WRITABLE", "medium", "group_writable"))
    if mode & stat.S_IROTH:
        violations.append(("SENSITIVE-WORLD-READABLE", world_readable_severity, "world_readable"))

    return violations


def _message_for_rule(rule: str, rel_path: str) -> str:
    """Возвращает человекочитаемое сообщение для конкретного permission-rule."""
    if rule == "group_writable":
        return f"Sensitive file is group-writable: {rel_path}"
    if rule == "world_readable":
        return f"Sensitive file is world-readable: {rel_path}"
    if rule == "world_writable":
        return f"Sensitive file is world-writable: {rel_path}"
    return f"Sensitive file has unsafe permissions: {rel_path}"


def _exclude_dirnames(dirnames: List[str], excluded: frozenset[str]) -> None:
    """Исключает директории из обхода по настройкам анализатора."""
    dirnames[:] = [d for d in dirnames if d not in excluded]


def _summary_example_from_finding(finding: Finding) -> Dict[str, str]:
    """Нормализует Finding в компактный example-объект для summary."""
    return {
        "relative_path": str(finding.metadata.get("relative_path", "")),
        "rule": str(finding.metadata.get("rule", "")),
        "mode_octal": str(finding.metadata.get("mode_octal", "")),
        "file_kind": str(finding.metadata.get("file_kind", "")),
    }


def _build_findings_for_file(
    prefix: str,
    instance_root: str,
    full_path: Path,
    rel_path: str,
    file_kind: str,
    world_readable_severity: str,
    mode: int,
) -> List[Finding]:
    """Строит Finding-объекты для всех нарушений прав конкретного файла."""
    findings: List[Finding] = []
    mode_octal = format(mode & 0o777, "03o")

    for rule_suffix, severity, rule in _permission_violations(mode, world_readable_severity):
        findings.append(
            Finding(
                id=f"{prefix}-{rule_suffix}",
                kind="misconfig",
                message=_message_for_rule(rule, rel_path),
                severity=severity,
                instance_root=instance_root,
                evidence={"path": str(full_path)},
                metadata={
                    "relative_path": rel_path,
                    "mode_octal": mode_octal,
                    "rule": rule,
                    "file_kind": file_kind,
                },
            )
        )

    return findings


class FilePermissionsAnalyzer:
    """Ищет чувствительные файлы с небезопасными POSIX-правами доступа.

    Проверяет world-writable, group-writable и world-readable для набора
    чувствительных файлов вроде корневого `config.php`, `.env`, приватных `*.pem`, `*.key`.
    По каждому нарушению создаёт отдельный Finding с kind=`misconfig`.
    """

    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
        analyzer_cfg = _get_analyzer_cfg(ctx)
        limits = analyzer_cfg.limits
        findings: List[Finding] = []

        for inst in _iter_instances(result):
            cms_name = getattr(inst, "cms_name", None) or "CMS"
            prefix = str(cms_name).upper()

            root_str = getattr(inst, "root_path", None)
            if not root_str or not str(root_str).strip():
                continue

            try:
                inst_root = Path(str(root_str)).expanduser().resolve(strict=False)
            except Exception:
                inst_root = Path(str(root_str)).expanduser()

            if not inst_root.exists() or not inst_root.is_dir():
                findings.append(
                    Finding(
                        id=f"{prefix}-PERMISSIONS-INSTANCE-ROOT-INVALID",
                        kind="error",
                        message=f"Instance root path is not a directory: {inst_root}",
                        severity="low",
                        instance_root=str(inst_root),
                        metadata={"root_path": str(root_str)},
                    )
                )
                continue

            total_violations = 0
            by_severity: Counter[str] = Counter()
            by_rule: Counter[str] = Counter()
            by_file_kind: Counter[str] = Counter()
            examples: List[Dict[str, str]] = []

            for dirpath, _dirnames, filenames in os.walk(inst_root, topdown=True, followlinks=False):
                _exclude_dirnames(_dirnames, analyzer_cfg.excluded_dirs)

                for fname in filenames:
                    # Сначала дешёво фильтруем кандидатов по пути, не делая stat() для всего подряд.
                    full_path = Path(dirpath) / fname
                    rel_path = _safe_relpath(full_path, inst_root)
                    rel_path_obj = Path(rel_path)

                    matched = _match_sensitive_file(rel_path_obj)
                    if not matched:
                        continue

                    if full_path.is_symlink():
                        continue

                    file_kind, world_readable_severity = matched

                    try:
                        mode = full_path.stat().st_mode
                    except Exception:
                        # Ошибки доступа к отдельному файлу не должны ронять весь analyzer.
                        continue

                    file_findings = _build_findings_for_file(
                        prefix=prefix,
                        instance_root=str(inst_root),
                        full_path=full_path,
                        rel_path=rel_path,
                        file_kind=file_kind,
                        world_readable_severity=world_readable_severity,
                        mode=mode,
                    )

                    for item in file_findings:
                        total_violations += 1
                        by_severity[item.severity] += 1
                        by_rule[str(item.metadata.get("rule", ""))] += 1
                        by_file_kind[str(item.metadata.get("file_kind", ""))] += 1
                        if len(examples) < limits.max_examples:
                            examples.append(_summary_example_from_finding(item))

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
                            "count_total": total_violations,
                            "by_severity": dict(by_severity.most_common()),
                            "by_rule": dict(by_rule.most_common()),
                            "by_file_kind": dict(by_file_kind.most_common()),
                            "examples": examples[: limits.max_examples],
                            "limits": {"max_examples": limits.max_examples},
                        },
                    )
                )

        return findings


__all__ = ["FilePermissionsAnalyzer"]
