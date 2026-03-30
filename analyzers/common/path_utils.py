"""Общие helper-функции нормализации путей для analyzer engines."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Any, Optional


def normalize_instance_root(root_str: Any) -> Optional[Path]:
    """Возвращает нормализованный корень инстанса или ``None``."""

    if not root_str or not str(root_str).strip():
        return None
    try:
        return Path(str(root_str)).expanduser().resolve(strict=False)
    except Exception:
        return Path(str(root_str)).expanduser()


def normalize_posix_path(value: Any) -> str:
    """Нормализует произвольное path-like значение в POSIX-вид."""

    raw = str(value or "").strip().replace("\\", "/")
    if not raw:
        return ""
    return PurePosixPath(raw).as_posix()


def normalize_relative_config_path(value: Any) -> str:
    """Нормализует относительный путь из конфига и убирает ведущие ``/`` и ``.``."""

    raw = normalize_posix_path(value).lstrip("/")
    if not raw:
        return ""
    parts = [part for part in PurePosixPath(raw).parts if part not in {"", "."}]
    return PurePosixPath(*parts).as_posix() if parts else ""


def normalize_relative_path(path: str | Path, root: Path) -> Optional[str]:
    """Возвращает POSIX-путь относительно ``root``, если цель принадлежит инстансу."""

    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        candidate = candidate.resolve(strict=False)
    except Exception:
        pass
    try:
        return candidate.relative_to(root).as_posix()
    except Exception:
        return None


def safe_relpath(path: Path, root: Path) -> str:
    """Возвращает относительный POSIX-путь с безопасным fallback на абсолютный."""

    rel_path = normalize_relative_path(path, root)
    return rel_path if rel_path is not None else normalize_posix_path(path)


def file_ext(name: str) -> str:
    """Возвращает расширение файла, включая составные архивные суффиксы."""

    lower = str(name).lower()
    for suffix in (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz"):
        if lower.endswith(suffix):
            return suffix
    return PurePosixPath(lower).suffix or ""


def top_dir(rel_path: str) -> str:
    """Возвращает верхнеуровневую директорию для агрегирования summary."""

    parts = [part for part in normalize_posix_path(rel_path).split("/") if part]
    if not parts or len(parts) == 1:
        return "<root>"
    return parts[0]


__all__ = [
    "file_ext",
    "normalize_instance_root",
    "normalize_posix_path",
    "normalize_relative_config_path",
    "normalize_relative_path",
    "safe_relpath",
    "top_dir",
]
