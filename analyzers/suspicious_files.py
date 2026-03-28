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
    # Оставляем только лимиты для формирования summary,
    # чтобы не раздувать метаданные отчёта.
    max_examples: int
    max_top_extensions: int
    max_top_directories: int


@dataclass(frozen=True)
class _AnalyzerConfig:
    limits: _ScanLimits
    excluded_dirs: frozenset[str]


_DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset({".git", "__pycache__", ".venv", "venv"})

_WEB_EXPOSURE_RULE_METADATA: Dict[str, Dict[str, str]] = {
    "SUSPICIOUS-ENV-FILE": {"rule": "env", "file_kind": "env"},
    "SUSPICIOUS-CONFIG-BACKUP": {"rule": "config_backup", "file_kind": "config_backup"},
    "SUSPICIOUS-SQL-DUMP": {"rule": "sql_dump", "file_kind": "sql_dump"},
    "SUSPICIOUS-ARCHIVE-FILE": {"rule": "archive", "file_kind": "archive"},
    "SUSPICIOUS-BACKUP-ARTIFACT": {"rule": "backup_artifact", "file_kind": "backup_artifact"},
    "SUSPICIOUS-LOG-FILE": {"rule": "log", "file_kind": "log"},
}


def _get_analyzer_cfg(ctx: ScanContext) -> _AnalyzerConfig:
    # Читаем настройки анализатора из общего конфига.
    # Если секция отсутствует/некорректна - используем дефолты.
    cfg: Dict[str, Any] = {}
    if isinstance(ctx.config, dict):
        cfg = (ctx.config.get("analyzers", {}) or {}).get("suspicious_files", {}) or {}

    def _int(key: str, default: int) -> int:
        # Безопасное преобразование к int: неверное значение не ломает запуск.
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

    limits = _ScanLimits(
        max_examples=_int("max_examples", 20),
        max_top_extensions=_int("max_top_extensions", 10),
        max_top_directories=_int("max_top_directories", 10),
    )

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

    return _AnalyzerConfig(
        limits=limits,
        excluded_dirs=excluded_dirs,
    )


def _iter_instances(result: Result) -> Iterable[Any]:
    # result.cms_data обычно содержит список инстансов по каждому CMS.
    # Обходим их единообразно, игнорируя пустые значения.
    for instances in (result.cms_data or {}).values():
        if not instances:
            continue
        for inst in instances:
            yield inst


def _safe_relpath(path: Path, root: Path) -> str:
    # Пытаемся вернуть относительный путь для удобного вывода.
    # Если не получилось, возвращаем исходный (абсолютный/как есть).
    try:
        return str(path.relative_to(root))
    except Exception:
        return str(path)


def _top_dir(rel_path: str) -> str:
    # Верхнеуровневая директория нужна для агрегации статистики в summary.
    parts = rel_path.replace("\\", "/").split("/")
    parts = [p for p in parts if p]
    if not parts or len(parts) == 1:
        return "<root>"
    return parts[0]


def _file_ext(name: str) -> str:
    # Стандартный Path.suffix не видит "составные" расширения архивов,
    # поэтому обрабатываем их вручную.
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


def _exclude_dirnames(dirnames: List[str], excluded: frozenset[str]) -> None:
    # Исключаем директории из настроек анализатора.
    dirnames[:] = [d for d in dirnames if d not in excluded]


def _finding_metadata_for_rule(rule_suffix: str, rel_path: str) -> Dict[str, str]:
    metadata = dict(_WEB_EXPOSURE_RULE_METADATA.get(rule_suffix, {}))
    metadata["relative_path"] = rel_path
    return metadata


def _critical_match(filename: str) -> Optional[Tuple[str, str]]:
    # Критичные паттерны: потенциальная утечка секретов/конфигов/баз.
    # По ним создаются отдельные Finding с повышенной важностью.
    n = filename.lower()

    if n == ".env" or n.startswith(".env."):
        return ("SUSPICIOUS-ENV-FILE", "high")

    if n in {"config.php.bak", "config.php~", "wp-config.php~", "wp-config.php.bak"}:
        return ("SUSPICIOUS-CONFIG-BACKUP", "high")

    return None


def _bulk_match(filename: str) -> Optional[Tuple[str, str]]:
    # Массовые паттерны: чаще всего "технический мусор" или артефакты,
    # которые важны в сумме, но не всегда критичны по одному файлу.
    n = filename.lower()
    ext = _file_ext(n)

    if ext in {".zip", ".7z", ".rar", ".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz"}:
        return ("SUSPICIOUS-ARCHIVE-FILE", "medium")

    if ext in {".bak", ".old", ".swp", ".tmp"} or n.endswith("~"):
        return ("SUSPICIOUS-BACKUP-ARTIFACT", "low")

    if ext == ".log":
        return ("SUSPICIOUS-LOG-FILE", "low")

    return None


def _should_ignore_bulk_by_path(rel_path: str) -> bool:
    # Allowlist: в тестовых/фикстурных путях bulk-артефакты обычно нормальны.
    parts = [p for p in rel_path.replace("\\", "/").lower().split("/") if p]
    return any(part in {"tests", "fixtures"} for part in parts)


def _sql_dump_like_match(filename: str, rel_path: str) -> Optional[Tuple[str, str]]:
    # .sql считаем критичным только если файл/путь похож на дамп.
    # Отдельно игнорируем .sql внутри lib/.
    n = filename.lower()
    if not n.endswith(".sql"):
        return None

    parts = [p for p in rel_path.replace("\\", "/").lower().split("/") if p]
    if "lib" in parts:
        return None

    dump_like_names = {"dump.sql", "backup.sql", "db.sql", "database.sql", "sql_dump.sql"}
    dump_like_name_tokens = {"dump", "backup", "export", "snapshot"}
    dump_like_path_tokens = {"dump", "dumps", "backup", "backups", "sql-dumps", "db-dumps"}

    if n in dump_like_names:
        return ("SUSPICIOUS-SQL-DUMP", "high")
    if any(token in n for token in dump_like_name_tokens):
        return ("SUSPICIOUS-SQL-DUMP", "high")
    if any(part in dump_like_path_tokens for part in parts):
        return ("SUSPICIOUS-SQL-DUMP", "high")
    return None


class SuspiciousFilesAnalyzer:
    """Ищет подозрительные файлы внутри установок CMS.

    - использует реальные инстансы из `result.cms_data`
    - создаёт отдельные Finding для критичных совпадений
    - массовые совпадения агрегирует в summary
    """

    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
        analyzer_cfg = _get_analyzer_cfg(ctx)
        limits = analyzer_cfg.limits
        findings: List[Finding] = []

        for inst in _iter_instances(result):
            cms_name = getattr(inst, "cms_name", None) or "CMS"
            prefix = str(cms_name).upper()

            # Каждый инстанс должен указывать корневую директорию установки.
            root_str = getattr(inst, "root_path", None)
            if not root_str or not str(root_str).strip():
                continue

            # resolve() на Windows может падать на проблемных путях/правах,
            # поэтому делаем best-effort нормализацию с fallback.
            try:
                inst_root = Path(str(root_str)).expanduser().resolve(strict=False)
            except Exception:
                inst_root = Path(str(root_str)).expanduser()

            if not inst_root.exists() or not inst_root.is_dir():
                # Некорректный root_path фиксируем отдельной мягкой ошибкой.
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

            # Если внутри CMS-установки обнаружена директория .git -
            # это часто признак утечки/неправильной публикации.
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
            by_ext: Counter[str] = Counter()
            by_topdir: Counter[str] = Counter()
            examples: List[str] = []

            # topdown=True позволяет "обрезать" ветки, меняя dirnames на месте.
            for dirpath, dirnames, filenames in os.walk(inst_root, topdown=True, followlinks=False):
                _exclude_dirnames(dirnames, analyzer_cfg.excluded_dirs)

                for fname in filenames:
                    full_path = Path(dirpath) / fname
                    try:
                        norm_path = str(full_path.resolve())
                    except Exception:
                        norm_path = str(full_path)

                    # Защита от дублей (например, из-за хитрых путей/ссылок).
                    if norm_path in seen_paths:
                        continue

                    crit = _critical_match(fname)
                    if crit:
                        rule_suffix, sev = crit
                        rel_path = _safe_relpath(full_path, inst_root)
                        seen_paths.add(norm_path)
                        findings.append(
                            Finding(
                                id=f"{prefix}-{rule_suffix}",
                                kind="suspicious",
                                message=f"Suspicious file found: {fname}",
                                severity=sev,
                                instance_root=str(inst_root),
                                metadata=_finding_metadata_for_rule(rule_suffix, rel_path),
                                evidence={"path": norm_path},
                            )
                        )
                        continue

                    rel_path = _safe_relpath(full_path, inst_root)

                    # .sql - критичный только в dump-like сценариях.
                    sql_crit = _sql_dump_like_match(fname, rel_path)
                    if sql_crit:
                        rule_suffix, sev = sql_crit
                        seen_paths.add(norm_path)
                        findings.append(
                            Finding(
                                id=f"{prefix}-{rule_suffix}",
                                kind="suspicious",
                                message=f"Suspicious file found: {fname}",
                                severity=sev,
                                instance_root=str(inst_root),
                                metadata=_finding_metadata_for_rule(rule_suffix, rel_path),
                                evidence={"path": norm_path},
                            )
                        )
                        continue

                    bulk = _bulk_match(fname)
                    if not bulk:
                        continue

                    if _should_ignore_bulk_by_path(rel_path):
                        continue

                    seen_paths.add(norm_path)
                    bulk_total += 1

                    # Сбор агрегированной статистики для summary.
                    ext = _file_ext(fname) or "<none>"
                    by_ext[ext] += 1
                    by_topdir[_top_dir(rel_path)] += 1

                    if len(examples) < limits.max_examples:
                        examples.append(rel_path)

                    rule_suffix, sev = bulk
                    findings.append(
                        Finding(
                            id=f"{prefix}-{rule_suffix}",
                            kind="suspicious",
                            message=f"Suspicious file found: {fname}",
                            severity=sev,
                            instance_root=str(inst_root),
                            metadata=_finding_metadata_for_rule(rule_suffix, rel_path),
                            evidence={"path": norm_path},
                        )
                    )

            # Сводка по массовым совпадениям для удобной аналитики.
            if bulk_total > 0:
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
                            "limits": {"max_examples": limits.max_examples},
                        },
                    )
                )

        return findings


__all__ = ["SuspiciousFilesAnalyzer"]
