"""Moodle-specific правила сопоставления suspicious files для generic engine."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Optional

from analyzers.common.path_utils import file_ext, normalize_posix_path


_WEB_EXPOSURE_RULE_METADATA: dict[str, dict[str, str]] = {
    "SUSPICIOUS-ENV-FILE": {"rule": "env", "file_kind": "env"},
    "SUSPICIOUS-CONFIG-BACKUP": {"rule": "config_backup", "file_kind": "config_backup"},
    "SUSPICIOUS-SQL-DUMP": {"rule": "sql_dump", "file_kind": "sql_dump"},
    "SUSPICIOUS-ARCHIVE-FILE": {"rule": "archive", "file_kind": "archive"},
    "SUSPICIOUS-BACKUP-ARTIFACT": {"rule": "backup_artifact", "file_kind": "backup_artifact"},
    "SUSPICIOUS-LOG-FILE": {"rule": "log", "file_kind": "log"},
}


def critical_match(filename: str, rel_path: str) -> Optional[dict[str, str]]:
    """Возвращает high-severity правило для критичных Moodle filename-ов."""

    lower_name = str(filename).lower()

    if lower_name == ".env" or lower_name.startswith(".env."):
        return {"rule_suffix": "SUSPICIOUS-ENV-FILE", "severity": "high"}

    if lower_name in {"config.php.bak", "config.php~"}:
        return {"rule_suffix": "SUSPICIOUS-CONFIG-BACKUP", "severity": "high"}

    return None


def sql_like_critical_match(filename: str, rel_path: str) -> Optional[dict[str, str]]:
    """Считает SQL-файлы критичными только если путь похож на dump-like сценарий Moodle."""

    lower_name = str(filename).lower()
    if not lower_name.endswith(".sql"):
        return None

    parts = [part for part in normalize_posix_path(rel_path).lower().split("/") if part]
    if "lib" in parts:
        return None

    dump_like_names = {"dump.sql", "backup.sql", "db.sql", "database.sql", "sql_dump.sql"}
    dump_like_name_tokens = {"dump", "backup", "export", "snapshot"}
    dump_like_path_tokens = {"dump", "dumps", "backup", "backups", "sql-dumps", "db-dumps"}

    if lower_name in dump_like_names:
        return {"rule_suffix": "SUSPICIOUS-SQL-DUMP", "severity": "high"}
    if any(token in lower_name for token in dump_like_name_tokens):
        return {"rule_suffix": "SUSPICIOUS-SQL-DUMP", "severity": "high"}
    if any(part in dump_like_path_tokens for part in parts):
        return {"rule_suffix": "SUSPICIOUS-SQL-DUMP", "severity": "high"}
    return None


def bulk_match(filename: str, rel_path: str) -> Optional[dict[str, str]]:
    """Возвращает bulk suspicious match-ы с более слабым сигналом для Moodle."""

    lower_name = str(filename).lower()
    ext = file_ext(lower_name)

    if ext in {".zip", ".7z", ".rar", ".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz"}:
        return {"rule_suffix": "SUSPICIOUS-ARCHIVE-FILE", "severity": "medium"}

    if ext in {".bak", ".old", ".swp", ".tmp"} or lower_name.endswith("~"):
        return {"rule_suffix": "SUSPICIOUS-BACKUP-ARTIFACT", "severity": "low"}

    if ext == ".log":
        return {"rule_suffix": "SUSPICIOUS-LOG-FILE", "severity": "low"}

    return None


def ignore_bulk_by_path(rel_path: str) -> bool:
    """Пропускает ожидаемые bulk-артефакты в известных test/fixture директориях."""

    parts = [part for part in normalize_posix_path(rel_path).lower().split("/") if part]
    return any(part in {"tests", "fixtures"} for part in parts)


def build_finding_metadata(rule_suffix: str, rel_path: str) -> dict[str, str]:
    """Строит нормализованную metadata, переиспользуемую suspicious и web exposure analyzer-ами."""

    metadata = dict(_WEB_EXPOSURE_RULE_METADATA.get(rule_suffix, {}))
    metadata["relative_path"] = PurePosixPath(normalize_posix_path(rel_path)).as_posix()
    return metadata


__all__ = [
    "build_finding_metadata",
    "bulk_match",
    "critical_match",
    "ignore_bulk_by_path",
    "sql_like_critical_match",
]
