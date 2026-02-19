from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.context import ScanContext
from core.models import Finding, Result


@dataclass(frozen=True)
class _ScanLimits:
    max_files_scanned: int
    max_depth: int
    max_bulk_findings: int
    max_examples: int
    max_top_extensions: int
    max_top_directories: int


def _get_limits(ctx: ScanContext) -> _ScanLimits:
    cfg: Dict[str, Any] = {}
    if isinstance(ctx.config, dict):
        cfg = (ctx.config.get("analyzers", {}) or {}).get("suspicious_files", {}) or {}

    def _int(key: str, default: int) -> int:
        try:
            return int(cfg.get(key, default))
        except Exception:
            return default

    return _ScanLimits(
        max_files_scanned=_int("max_files_scanned", 25_000),
        max_depth=_int("max_depth", 25),
        max_bulk_findings=_int("max_bulk_findings", 50),
        max_examples=_int("max_examples", 20),
        max_top_extensions=_int("max_top_extensions", 10),
        max_top_directories=_int("max_top_directories", 10),
    )


def _iter_instances(result: Result) -> Iterable[Any]:
    for instances in (result.cms_data or {}).values():
        if not instances:
            continue
        for inst in instances:
            yield inst


def _safe_relpath(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except Exception:
        return str(path)


def _top_dir(rel_path: str) -> str:
    parts = rel_path.replace("\\", "/").split("/")
    parts = [p for p in parts if p]
    return parts[0] if parts else "."


def _file_ext(name: str) -> str:
    n = name.lower()
    if n.endswith(".tar.gz"):
        return ".tar.gz"
    if n.endswith(".tar.bz2"):
        return ".tar.bz2"
    if n.endswith(".tar.xz"):
        return ".tar.xz"
    if n.endswith(".tgz"):
        return ".tgz"
    return Path(n).suffix or ""


def _exclude_dirnames(dirnames: List[str]) -> None:
    excluded = {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        "vendor",
        "cache",
        "tmp",
        "temp",
        "moodledata",
    }
    dirnames[:] = [d for d in dirnames if d not in excluded]


def _critical_match(filename: str) -> Optional[Tuple[str, str]]:
    n = filename.lower()

    if n == ".env" or n.startswith(".env."):
        return ("SUSPICIOUS-ENV-FILE", "high")

    if n in {"config.php.bak", "config.php~", "wp-config.php~", "wp-config.php.bak"}:
        return ("SUSPICIOUS-CONFIG-BACKUP", "high")

    if n.endswith(".sql") or n in {"dump.sql", "backup.sql", "db.sql"}:
        return ("SUSPICIOUS-SQL-DUMP", "high")

    return None


def _bulk_match(filename: str) -> Optional[Tuple[str, str]]:
    n = filename.lower()
    ext = _file_ext(n)

    if ext in {".zip", ".7z", ".rar", ".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz"}:
        return ("SUSPICIOUS-ARCHIVE-FILE", "medium")

    if ext in {".bak", ".old", ".swp", ".tmp"} or n.endswith("~"):
        return ("SUSPICIOUS-BACKUP-ARTIFACT", "low")

    if ext == ".log":
        return ("SUSPICIOUS-LOG-FILE", "low")

    return None


class SuspiciousFilesAnalyzer:
    """Ищет "подозрительные" файлы внутри установок CMS.

    - использует реальные инстансы из `result.cms_data`
    - выдаёт отдельные Finding для критичных совпадений
    - массовые совпадения агрегирует в summary
    - ограничивает стоимость поиска (лимиты, пропуск тяжёлых директорий)
    """

    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
        limits = _get_limits(ctx)
        findings: List[Finding] = []

        for inst in _iter_instances(result):
            cms_name = getattr(inst, "cms_name", None) or "CMS"
            prefix = str(cms_name).upper()

            root_str = getattr(inst, "root_path", None)
            if not root_str or not str(root_str).strip():
                continue
            # resolve() на Windows может упасть на проблемных путях/правам,
            # поэтому делаем best-effort нормализацию с fallback.
            try:
                inst_root = Path(str(root_str)).expanduser().resolve(strict=False)
            except Exception:
                inst_root = Path(str(root_str)).expanduser()
            if not inst_root.exists() or not inst_root.is_dir():
                findings.append(
                    Finding(
                        id=f"{prefix}-SUSPICIOUS-INSTANCE-ROOT-INVALID",
                        kind="error",
                        message=f"Instance root path is not a directory: {inst_root}",
                        severity="low",
                        instance_root=str(inst_root),
                        metadata={"root_path": str(root_str)},
                    )
                )
                continue

            seen_paths: set[str] = set()

            scanned_files = 0
            truncated_scan = False

            # Если внутри CMS-установки обнаружена директория .git — это часто признак утечки/неправильной публикации.
            git_dir = inst_root / ".git"
            if git_dir.exists() and git_dir.is_dir():
                findings.append(
                    Finding(
                        id=f"{prefix}-SUSPICIOUS-GIT-DIR",
                        kind="suspicious",
                        message="Suspicious directory found: .git",
                        severity="medium",
                        instance_root=str(inst_root),
                        evidence={"path": str(git_dir)},
                    )
                )

            bulk_total = 0
            bulk_details_added = 0
            by_ext: Counter[str] = Counter()
            by_topdir: Counter[str] = Counter()
            examples: List[str] = []

            for dirpath, dirnames, filenames in os.walk(inst_root, topdown=True, followlinks=False):
                _exclude_dirnames(dirnames)

                # Ограничение глубины.
                try:
                    rel_dir = Path(dirpath).relative_to(inst_root)
                    depth = len(rel_dir.parts)
                except Exception:
                    depth = 0
                if depth >= limits.max_depth:
                    dirnames[:] = []

                for fname in filenames:
                    scanned_files += 1
                    if scanned_files > limits.max_files_scanned:
                        truncated_scan = True
                        break

                    full_path = Path(dirpath) / fname
                    try:
                        norm_path = str(full_path.resolve())
                    except Exception:
                        norm_path = str(full_path)
                    if norm_path in seen_paths:
                        continue

                    crit = _critical_match(fname)
                    if crit:
                        rule_suffix, sev = crit
                        seen_paths.add(norm_path)
                        findings.append(
                            Finding(
                                id=f"{prefix}-{rule_suffix}",
                                kind="suspicious",
                                message=f"Suspicious file found: {fname}",
                                severity=sev,
                                instance_root=str(inst_root),
                                evidence={"path": norm_path},
                            )
                        )
                        continue

                    bulk = _bulk_match(fname)
                    if not bulk:
                        continue

                    seen_paths.add(norm_path)
                    bulk_total += 1

                    rel_path = _safe_relpath(full_path, inst_root)
                    ext = _file_ext(fname) or "<none>"
                    by_ext[ext] += 1
                    by_topdir[_top_dir(rel_path)] += 1

                    if len(examples) < limits.max_examples:
                        examples.append(rel_path)

                    if bulk_details_added < limits.max_bulk_findings:
                        rule_suffix, sev = bulk
                        findings.append(
                            Finding(
                                id=f"{prefix}-{rule_suffix}",
                                kind="suspicious",
                                message=f"Suspicious file found: {fname}",
                                severity=sev,
                                instance_root=str(inst_root),
                                evidence={"path": norm_path},
                            )
                        )
                        bulk_details_added += 1

                if truncated_scan:
                    break

            detail_truncated = bulk_total > bulk_details_added
            if bulk_total > 0 and (detail_truncated or truncated_scan):
                findings.append(
                    Finding(
                        id=f"{prefix}-SUSPICIOUS-FILES-SUMMARY",
                        kind="suspicious",
                        message=f"Suspicious files summary for {cms_name}",
                        severity="medium",
                        instance_root=str(inst_root),
                        metadata={
                            "count_total": bulk_total,
                            "by_extension": dict(by_ext.most_common(limits.max_top_extensions)),
                            "top_directories": dict(by_topdir.most_common(limits.max_top_directories)),
                            "examples": examples[: limits.max_examples],
                            "limits": {
                                "max_files_scanned": limits.max_files_scanned,
                                "max_depth": limits.max_depth,
                                "max_bulk_findings": limits.max_bulk_findings,
                                "max_examples": limits.max_examples,
                            },
                            "truncated": bool(truncated_scan or detail_truncated),
                            "truncated_scan": bool(truncated_scan),
                            "truncated_details": bool(detail_truncated),
                        },
                    )
                )

        return findings


__all__ = ["SuspiciousFilesAnalyzer"]
