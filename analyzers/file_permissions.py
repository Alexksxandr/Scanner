from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from core.context import ScanContext
from core.models import Finding, Result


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


def _match_sensitive_file(filename: str) -> Optional[Tuple[str, str]]:
    """Определяет, относится ли файл к чувствительным, и его policy для world-readable.

    Возвращает:
    - file_kind для metadata
    - severity для правила world_readable
    """
    n = filename.lower()

    if n == "config.php":
        return ("config", "medium")
    if n == ".env" or n.startswith(".env."):
        return ("env", "high")
    if n.endswith(".key"):
        return ("key", "high")
    if n.endswith(".pem"):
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
    mode_octal = oct(mode & 0o777)

    for rule_suffix, severity, rule in _permission_violations(mode, world_readable_severity):
        findings.append(
            Finding(
                id=f"{prefix}-{rule_suffix}",
                kind="misconfig",
                message=f"Sensitive file has unsafe permissions: {rel_path}",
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
    чувствительных файлов вроде `config.php`, `.env`, `*.pem`, `*.key`.
    По каждому нарушению создаёт отдельный Finding с kind=`misconfig`.
    """

    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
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

            for dirpath, _dirnames, filenames in os.walk(inst_root, topdown=True, followlinks=False):
                for fname in filenames:
                    # Сначала дешёво фильтруем файлы по имени, не делая stat() для всего подряд.
                    matched = _match_sensitive_file(fname)
                    if not matched:
                        continue

                    file_kind, world_readable_severity = matched
                    full_path = Path(dirpath) / fname
                    rel_path = _safe_relpath(full_path, inst_root)

                    try:
                        mode = full_path.stat().st_mode
                    except Exception:
                        # Ошибки доступа к отдельному файлу не должны ронять весь analyzer.
                        continue

                    findings.extend(
                        _build_findings_for_file(
                            prefix=prefix,
                            instance_root=str(inst_root),
                            full_path=full_path,
                            rel_path=rel_path,
                            file_kind=file_kind,
                            world_readable_severity=world_readable_severity,
                            mode=mode,
                        )
                    )

        return findings


__all__ = ["FilePermissionsAnalyzer"]
