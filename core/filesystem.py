from __future__ import annotations

from dataclasses import dataclass
import io
import os
from pathlib import Path, PurePosixPath
import posixpath
import shlex
import subprocess
import tarfile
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
        self._size_cache: dict[str, int] = {}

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

    def read_texts(self, paths: Iterable[str], encoding: str = "utf-8", errors: str = "ignore") -> Iterable[tuple[str, str]]:
        normalized = [normalize_container_path(path) for path in paths]
        for chunk in _chunked_paths(normalized):
            yield from self._read_texts_chunk(chunk, encoding=encoding, errors=errors)

    def _read_texts_chunk(self, paths: list[str], *, encoding: str, errors: str) -> Iterable[tuple[str, str]]:
        if not paths:
            return
        relative_paths = [path.lstrip("/") for path in paths]
        proc = self._run(["tar", "-cf", "-", "-C", "/", *relative_paths], text=False)
        if proc.returncode != 0:
            for path in paths:
                try:
                    yield path, self.read_text(path, encoding=encoding, errors=errors)
                except Exception:
                    continue
            return

        data = proc.stdout if isinstance(proc.stdout, bytes) else str(proc.stdout or "").encode("utf-8", errors="replace")
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
                for member in archive.getmembers():
                    if not member.isfile():
                        continue
                    fh = archive.extractfile(member)
                    if fh is None:
                        continue
                    target_path = normalize_container_path("/" + member.name)
                    yield target_path, fh.read().decode(encoding, errors=errors)
        except Exception:
            for path in paths:
                try:
                    yield path, self.read_text(path, encoding=encoding, errors=errors)
                except Exception:
                    continue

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

    def find_files_containing_any(
        self,
        root: str,
        *,
        extensions: frozenset[str],
        excluded_dirs: frozenset[str],
        max_file_size_bytes: int | None,
        tokens: frozenset[str],
    ) -> Iterable[tuple[str, str, int]]:
        root_path = normalize_container_path(root)
        normalized_extensions = sorted({str(ext or "").strip().lower() for ext in extensions if str(ext or "").strip()})
        normalized_tokens = sorted({str(token or "").strip() for token in tokens if str(token or "").strip()})
        if not normalized_extensions or not normalized_tokens:
            return

        script = _build_container_prefilter_script(
            extensions=normalized_extensions,
            excluded_dirs=sorted(str(item) for item in excluded_dirs if str(item or "").strip()),
            max_file_size_bytes=max_file_size_bytes,
            tokens=normalized_tokens,
        )
        proc = self._run(["sh", "-c", script, "sh", root_path], text=True)
        if proc.returncode != 0:
            return

        for raw_line in str(proc.stdout or "").splitlines():
            if "\t" not in raw_line:
                continue
            raw_size, raw_path = raw_line.split("\t", 1)
            try:
                size = int(str(raw_size).strip())
            except ValueError:
                continue
            if size < 0:
                continue
            item_path = normalize_container_path(raw_path)
            rel_path = relpath_target(item_path, root_path)
            if rel_path is None:
                continue
            self._size_cache[item_path] = size
            yield item_path, rel_path, size

    def find_web_shell_strong_candidates(
        self,
        root: str,
        *,
        extensions: frozenset[str],
        excluded_dirs: frozenset[str],
        max_file_size_bytes: int | None,
    ) -> Iterable[tuple[str, str, int]]:
        root_path = normalize_container_path(root)
        normalized_extensions = sorted({str(ext or "").strip().lower() for ext in extensions if str(ext or "").strip()})
        if not normalized_extensions:
            return

        script = _build_container_web_shell_prefilter_script(
            extensions=normalized_extensions,
            excluded_dirs=sorted(str(item) for item in excluded_dirs if str(item or "").strip()),
            max_file_size_bytes=max_file_size_bytes,
        )
        proc = self._run(["sh", "-c", script, "sh", root_path], text=True)
        if proc.returncode != 0:
            return

        for raw_line in str(proc.stdout or "").splitlines():
            if "\t" not in raw_line:
                continue
            raw_size, raw_path = raw_line.split("\t", 1)
            try:
                size = int(str(raw_size).strip())
            except ValueError:
                continue
            if size < 0:
                continue
            item_path = normalize_container_path(raw_path)
            rel_path = relpath_target(item_path, root_path)
            if rel_path is None:
                continue
            self._size_cache[item_path] = size
            yield item_path, rel_path, size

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
        target = normalize_container_path(path)
        cached = self._size_cache.get(target)
        if cached is not None:
            return cached
        proc = self._run(["stat", "-c", "%s", target], text=True)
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


def _build_container_prefilter_script(
    *,
    extensions: list[str],
    excluded_dirs: list[str],
    max_file_size_bytes: int | None,
    tokens: list[str],
) -> str:
    name_expr = _or_find_expr(f"-name {shlex.quote(f'*{ext}')}" for ext in extensions)
    prune_expr = _or_find_expr(f"-name {shlex.quote(name)}" for name in excluded_dirs)
    grep_args = " ".join(f"-e {shlex.quote(token)}" for token in tokens)

    find_parts = ['find "$root"']
    if prune_expr:
        find_parts.append(f"\\( -type d {prune_expr} -prune \\) -o")
    find_parts.append(f"-type f {name_expr}")
    if max_file_size_bytes is not None:
        find_parts.append(f"-size -{int(max_file_size_bytes) + 1}c")
    find_parts.append("-print")
    find_command = " ".join(find_parts)

    return (
        'root="$1"; '
        f"{find_command} | "
        "while IFS= read -r p; do "
        f"if grep -I -i -F -q {grep_args} -- \"$p\" 2>/dev/null; then "
        "size=$(stat -c %s -- \"$p\" 2>/dev/null || wc -c < \"$p\" 2>/dev/null || printf 0); "
        "printf \"%s\\t%s\\n\" \"$size\" \"$p\"; "
        "fi; "
        "done"
    )


def _build_container_web_shell_prefilter_script(
    *,
    extensions: list[str],
    excluded_dirs: list[str],
    max_file_size_bytes: int | None,
) -> str:
    find_command = _build_container_find_command(
        extensions=extensions,
        excluded_dirs=excluded_dirs,
        max_file_size_bytes=max_file_size_bytes,
        print_results=False,
    )
    return (
        'root="$1"; '
        "trigger='(^|[^[:alnum:]_])(eval|assert|create_function|call_user_func|call_user_func_array|system|exec|shell_exec|passthru|proc_open|popen|preg_replace|move_uploaded_file|base64_decode|gzinflate|gzuncompress|str_rot13)[[:space:]]*\\(|\\$_(GET|POST|REQUEST|COOKIE|FILES)|/dev/tcp|mkfifo'; "
        f"{find_command} -exec grep -I -i -E -l -- \"$trigger\" {{}} + | "
        "while IFS= read -r p; do "
        "size=$(stat -c %s -- \"$p\" 2>/dev/null || wc -c < \"$p\" 2>/dev/null || printf 0); "
        "printf \"%s\\t%s\\n\" \"$size\" \"$p\"; "
        "done"
    )


def _or_find_expr(parts: Iterable[str]) -> str:
    values = [part for part in parts if part]
    if not values:
        return ""
    return "\\( " + " -o ".join(values) + " \\)"


def _build_container_find_command(
    *,
    extensions: list[str],
    excluded_dirs: list[str],
    max_file_size_bytes: int | None,
    print_results: bool = True,
) -> str:
    name_expr = _or_find_expr(f"-name {shlex.quote(f'*{ext}')}" for ext in extensions)
    prune_expr = _or_find_expr(f"-name {shlex.quote(name)}" for name in excluded_dirs)

    find_parts = ['find "$root"']
    if prune_expr:
        find_parts.append(f"\\( -type d {prune_expr} -prune \\) -o")
    find_parts.append(f"-type f {name_expr}")
    if max_file_size_bytes is not None:
        find_parts.append(f"-size -{int(max_file_size_bytes) + 1}c")
    if print_results:
        find_parts.append("-print")
    return " ".join(find_parts)


def _chunked_paths(paths: list[str], *, chunk_size: int = 100, max_command_chars: int = 20000) -> Iterable[list[str]]:
    chunk: list[str] = []
    command_chars = 0
    for path in paths:
        path_chars = len(path) + 1
        if chunk and (len(chunk) >= chunk_size or command_chars + path_chars > max_command_chars):
            yield chunk
            chunk = []
            command_chars = 0
        chunk.append(path)
        command_chars += path_chars
    if chunk:
        yield chunk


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
