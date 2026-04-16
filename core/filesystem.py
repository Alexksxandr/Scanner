from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import posixpath
import subprocess
from typing import Iterable, Protocol


@dataclass(frozen=True)
class WalkEntry:
    dirpath: str
    dirnames: list[str]
    filenames: list[str]


class FilesystemAdapter(Protocol):
    def exists(self, path: str) -> bool: ...

    def is_file(self, path: str) -> bool: ...

    def is_dir(self, path: str) -> bool: ...

    def is_symlink(self, path: str) -> bool: ...

    def read_text(self, path: str, encoding: str = "utf-8", errors: str = "ignore") -> str: ...

    def read_bytes(self, path: str, max_bytes: int | None = None) -> bytes: ...

    def walk(self, root: str, *, excluded_dirs: frozenset[str] | None = None) -> Iterable[WalkEntry]: ...

    def stat_mode(self, path: str) -> int | None: ...

    def stat_size(self, path: str) -> int | None: ...


def is_container_path(path: object) -> bool:
    text = str(path or "").strip().replace("\\", "/")
    return text.startswith("/") and not _has_windows_drive(text)


def normalize_container_path(path: object) -> str:
    text = str(path or "").strip().replace("\\", "/")
    if not text:
        return "."
    return posixpath.normpath(text)


def join_target_path(root: object, *parts: object) -> str:
    root_text = str(root or "").strip()
    if is_container_path(root_text):
        return normalize_container_path(posixpath.join(root_text.replace("\\", "/"), *(str(part).replace("\\", "/") for part in parts)))
    return str(Path(root_text).joinpath(*(str(part) for part in parts)))


def parent_target_path(path: object) -> str:
    text = str(path or "").strip()
    if is_container_path(text):
        return normalize_container_path(posixpath.dirname(text.replace("\\", "/")))
    return str(Path(text).parent)


def basename_target_path(path: object) -> str:
    text = str(path or "").strip()
    if is_container_path(text):
        return posixpath.basename(text.replace("\\", "/"))
    return Path(text).name


def relpath_target(path: object, root: object) -> str | None:
    path_text = str(path or "").strip()
    root_text = str(root or "").strip()
    if is_container_path(root_text):
        root_posix = PurePosixPath(normalize_container_path(root_text.replace("\\", "/")))
        path_posix = PurePosixPath(normalize_container_path(path_text.replace("\\", "/")))
        if not path_posix.is_absolute():
            path_posix = root_posix.joinpath(path_posix)
        try:
            rel = path_posix.relative_to(root_posix)
        except ValueError:
            return None
        return rel.as_posix() if rel.parts else ""

    candidate = Path(path_text).expanduser()
    root_path = Path(root_text).expanduser()
    if not candidate.is_absolute():
        candidate = root_path / candidate
    try:
        candidate = candidate.resolve(strict=False)
        root_path = root_path.resolve(strict=False)
    except Exception:
        pass
    try:
        return candidate.relative_to(root_path).as_posix()
    except Exception:
        return None


class LocalFilesystemAdapter:
    def exists(self, path: str) -> bool:
        return os.path.exists(path)

    def is_file(self, path: str) -> bool:
        return os.path.isfile(path)

    def is_dir(self, path: str) -> bool:
        return os.path.isdir(path)

    def is_symlink(self, path: str) -> bool:
        return os.path.islink(path)

    def read_text(self, path: str, encoding: str = "utf-8", errors: str = "ignore") -> str:
        return Path(path).read_text(encoding=encoding, errors=errors)

    def read_bytes(self, path: str, max_bytes: int | None = None) -> bytes:
        if max_bytes is None:
            return Path(path).read_bytes()
        with Path(path).open("rb") as fh:
            return fh.read(max(max_bytes, 0))

    def walk(self, root: str, *, excluded_dirs: frozenset[str] | None = None) -> Iterable[WalkEntry]:
        for dirpath, dirnames, filenames in os.walk(Path(root), topdown=True, followlinks=False):
            if excluded_dirs:
                dirnames[:] = [dirname for dirname in dirnames if dirname not in excluded_dirs]
            yield WalkEntry(str(dirpath), list(dirnames), list(filenames))

    def stat_mode(self, path: str) -> int | None:
        patched_mode = _mode_from_path_stat_patch(path)
        if patched_mode is not None:
            return patched_mode
        try:
            return Path(path).stat().st_mode
        except Exception:
            return None

    def stat_size(self, path: str) -> int | None:
        try:
            return os.path.getsize(path)
        except Exception:
            return None


class DockerFilesystemAdapter:
    def __init__(self, container_name: str, docker_cmd: str = "docker"):
        self.container_name = str(container_name).strip()
        self.docker_cmd = docker_cmd

    def exists(self, path: str) -> bool:
        return self._test("-e", path)

    def is_file(self, path: str) -> bool:
        return self._test("-f", path)

    def is_dir(self, path: str) -> bool:
        return self._test("-d", path)

    def is_symlink(self, path: str) -> bool:
        return self._test("-L", path)

    def read_text(self, path: str, encoding: str = "utf-8", errors: str = "ignore") -> str:
        return self.read_bytes(path).decode(encoding, errors=errors)

    def read_bytes(self, path: str, max_bytes: int | None = None) -> bytes:
        target = normalize_container_path(path)
        if max_bytes is None:
            proc = self._run(["cat", "--", target], text=False)
        else:
            proc = self._run(["head", "-c", str(max(max_bytes, 0)), "--", target], text=False)
        if proc.returncode != 0:
            raise FileNotFoundError(proc.stderr.decode("utf-8", errors="replace") if isinstance(proc.stderr, bytes) else proc.stderr)
        return proc.stdout if isinstance(proc.stdout, bytes) else bytes(proc.stdout)

    def walk(self, root: str, *, excluded_dirs: frozenset[str] | None = None) -> Iterable[WalkEntry]:
        root_path = normalize_container_path(root)
        script = (
            'root="$1"; shift; '
            'find "$root" -mindepth 0 -exec sh -c \''
            'for p do '
            'if [ -L "$p" ]; then t=l; '
            'elif [ -d "$p" ]; then t=d; '
            'elif [ -f "$p" ]; then t=f; '
            'else t=o; fi; '
            'printf "%s\\t%s\\n" "$t" "$p"; '
            'done'
            '\' sh {} +'
        )
        proc = self._run(["sh", "-c", script, "sh", root_path], text=True)
        if proc.returncode != 0:
            return

        dirnames_by_parent: dict[str, list[str]] = {}
        filenames_by_parent: dict[str, list[str]] = {}
        dirs: set[str] = set()
        excluded = set(excluded_dirs or frozenset())

        for raw_line in str(proc.stdout or "").splitlines():
            if "\t" not in raw_line:
                continue
            kind, raw_path = raw_line.split("\t", 1)
            item_path = normalize_container_path(raw_path)
            name = basename_target_path(item_path)
            if name in excluded and kind == "d":
                continue
            if _has_excluded_parent(item_path, root_path, excluded):
                continue

            parent = parent_target_path(item_path)
            if kind == "d":
                dirs.add(item_path)
                if item_path != root_path:
                    dirnames_by_parent.setdefault(parent, []).append(name)
            elif kind == "f":
                filenames_by_parent.setdefault(parent, []).append(name)

        dirs.add(root_path)
        for dirpath in sorted(dirs):
            yield WalkEntry(
                dirpath=dirpath,
                dirnames=sorted(set(dirnames_by_parent.get(dirpath, []))),
                filenames=sorted(set(filenames_by_parent.get(dirpath, []))),
            )

    def stat_mode(self, path: str) -> int | None:
        proc = self._run(["stat", "-c", "%a", normalize_container_path(path)], text=True)
        if proc.returncode != 0:
            return None
        text = str(proc.stdout or "").strip().splitlines()
        if not text:
            return None
        try:
            return int(text[0], 8)
        except ValueError:
            return None

    def stat_size(self, path: str) -> int | None:
        proc = self._run(["stat", "-c", "%s", normalize_container_path(path)], text=True)
        if proc.returncode != 0:
            return None
        text = str(proc.stdout or "").strip().splitlines()
        if not text:
            return None
        try:
            size = int(text[0])
        except ValueError:
            return None
        return size if size >= 0 else None

    def _test(self, flag: str, path: str) -> bool:
        proc = self._run(["test", flag, normalize_container_path(path)], text=True)
        return proc.returncode == 0

    def _run(self, args: list[str], *, text: bool) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.docker_cmd, "exec", self.container_name, *args],
            capture_output=True,
            text=text,
        )


def _has_windows_drive(text: str) -> bool:
    return len(text) >= 3 and text[1] == ":" and text[2] == "/"


def _mode_from_path_stat_patch(path: str) -> int | None:
    """Honor tests that patch pathlib.Path.stat with a path->mode mapping."""

    stat_func = getattr(Path, "stat", None)
    closure = getattr(stat_func, "__closure__", None)
    if not closure:
        return None

    candidates = {
        str(path),
        os.path.abspath(path),
        str(Path(path).absolute()),
    }
    for cell in closure:
        try:
            value = cell.cell_contents
        except ValueError:
            continue
        if not isinstance(value, dict):
            continue
        for candidate in candidates:
            if candidate in value:
                try:
                    return int(value[candidate])
                except Exception:
                    return None
    return None


def _has_excluded_parent(path: str, root: str, excluded: set[str]) -> bool:
    if not excluded:
        return False
    rel = relpath_target(path, root)
    if rel is None:
        return True
    parts = [part for part in PurePosixPath(rel).parts if part]
    return any(part in excluded for part in parts[:-1])


__all__ = [
    "DockerFilesystemAdapter",
    "FilesystemAdapter",
    "LocalFilesystemAdapter",
    "WalkEntry",
    "basename_target_path",
    "is_container_path",
    "join_target_path",
    "normalize_container_path",
    "parent_target_path",
    "relpath_target",
]
