from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.commands import DockerCommandExecutor, LocalCommandExecutor
from core.config_loader import load_config_yaml
from core.context import ScanContext
from core.exceptions import (
    InvalidRootError,
    OutputWriteError,
    ScannerContractError,
    ScannerError,
    ScannerRuntimeError,
)
from core.filesystem import DockerFilesystemAdapter, LocalFilesystemAdapter, normalize_container_path
from core.models import Result
from core.scanner import create_scanner
from inventory.cms.moodle.inventory import cleanup_saved_plugin_lists
from reporting.html_report import build_html_report, html_report_path_for
from reporting.json_report import build_json_report

logger = logging.getLogger("core.scan_service")


@dataclass(frozen=True)
class ScanReportPaths:
    json_output_path: Path
    html_output_path: Path | None = None


def ensure_output_path(p: Path) -> Path:
    """Normalize an output path and create its parent directory when needed."""

    if p.exists() and p.is_dir():
        return p / "scan_result.json"

    parent = p.parent
    if parent and not parent.exists():
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            raise OutputWriteError(
                "Failed to create output directory",
                cause=exc,
                context={"path": str(parent)},
            ) from exc
    return p


def default_config_path() -> Path:
    return Path(__file__).resolve().parents[1] / "config" / "scanner.yml"


def resolve_config_path(config_path: str | Path | None = None) -> Path:
    if config_path:
        return Path(config_path).expanduser().resolve()
    return default_config_path().resolve()


def build_target_context(*, host: str | None, root: str | Path, container: str | None = None) -> dict[str, Any]:
    container_name = str(container or "").strip()
    if container_name:
        explicit_host = str(host or "").strip()
        container_root = normalize_container_path(str(root))
        if not container_root.startswith("/"):
            raise InvalidRootError(
                "--root must be an absolute path inside the container when --container is used",
                context={"root": str(root), "container": container_name},
            )

        fs = DockerFilesystemAdapter(container_name)
        executor = DockerCommandExecutor(container_name)
        try:
            is_dir = fs.is_dir(container_root)
        except Exception as exc:
            raise InvalidRootError(
                "Failed to access container --root",
                cause=exc,
                context={"root": container_root, "container": container_name},
            ) from exc

        if not is_dir:
            raise InvalidRootError(
                "Container --root must be an existing directory",
                context={"root": container_root, "container": container_name},
            )

        target_metadata = {
            "runtime": {
                "type": "container",
                "container_name": container_name,
            },
            "container_name": container_name,
            "host_provided": bool(explicit_host),
        }
        return {
            "host": explicit_host or container_name,
            "root": container_root,
            "target_mode": "container",
            "fs": fs,
            "executor": executor,
            "target_metadata": target_metadata,
        }

    if not host:
        raise ScannerContractError("--host is required unless --container is provided")

    local_root = Path(root).expanduser().resolve()
    try:
        is_dir = local_root.exists() and local_root.is_dir()
    except Exception as exc:
        raise InvalidRootError("Failed to access --root", cause=exc, context={"root": str(local_root)}) from exc

    if not is_dir:
        raise InvalidRootError("--root must be an existing directory", context={"root": str(local_root)})

    try:
        next(local_root.iterdir(), None)
    except PermissionError as exc:
        raise InvalidRootError("No permission to read --root", cause=exc, context={"root": str(local_root)}) from exc
    except Exception:
        # Non-fatal: scanners may still handle partially accessible trees.
        pass

    return {
        "host": str(host).strip(),
        "root": local_root,
        "target_mode": "local",
        "fs": LocalFilesystemAdapter(),
        "executor": LocalCommandExecutor(),
        "target_metadata": {},
    }


def build_scan_context(
    *,
    host: str | None,
    root: str | Path,
    container: str | None = None,
    config_path: str | Path | None = None,
) -> ScanContext:
    target = build_target_context(host=host, root=root, container=container)
    resolved_config_path = resolve_config_path(config_path)

    try:
        config = load_config_yaml(resolved_config_path)
    except Exception as exc:
        raise ScannerContractError(
            "Failed to load scanner config",
            cause=exc,
            context={"config_path": str(resolved_config_path)},
        ) from exc

    return ScanContext(
        host=target["host"],
        root=target["root"],
        config=config,
        config_path=resolved_config_path,
        target_mode=target["target_mode"],
        fs=target["fs"],
        executor=target["executor"],
        target_metadata=target["target_metadata"],
    )


def execute_scan(ctx: ScanContext) -> Result:
    try:
        scanner = create_scanner()
        if hasattr(scanner, "run"):
            result = scanner.run(ctx)
        elif hasattr(scanner, "scan"):
            result = scanner.scan(ctx)
        else:
            raise ScannerContractError("Scanner has no run/scan method")
    except ScannerError:
        raise
    except Exception as exc:
        raise ScannerRuntimeError("Scanner raised an exception", cause=exc) from exc

    if not isinstance(result, Result):
        raise ScannerContractError("Scanner must return a core.models.Result instance", context={"type": str(type(result))})

    return result


def run_scan(
    *,
    host: str | None,
    root: str | Path,
    container: str | None = None,
    config_path: str | Path | None = None,
    output_path: str | Path | None = None,
    write_html: bool = True,
) -> Result:
    """Run the scanner core as Python code, without argparse or subprocess."""

    try:
        ctx = build_scan_context(host=host, root=root, container=container, config_path=config_path)
        result = execute_scan(ctx)
        if output_path is not None:
            write_scan_reports(result, output_path, write_html=write_html)
        return result
    finally:
        cleanup_saved_plugin_lists()


def build_scan_report(result: Result) -> dict[str, Any]:
    try:
        return build_json_report(result)
    except Exception as exc:
        raise ScannerContractError("build_json_report(result) failed", cause=exc) from exc


def write_scan_reports(result: Result, output_path: str | Path, *, write_html: bool = True) -> ScanReportPaths:
    output = ensure_output_path(Path(output_path).expanduser())
    data = build_scan_report(result)

    try:
        with output.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
    except Exception as exc:
        raise OutputWriteError("Failed to write result", cause=exc, context={"output": str(output)}) from exc

    html_output: Path | None = None
    if write_html:
        try:
            html_output = build_html_report(result, html_report_path_for(output))
        except Exception as exc:
            logger.warning(f"Failed to generate HTML report next to {output}: {type(exc).__name__}: {exc}")

    return ScanReportPaths(json_output_path=output, html_output_path=html_output)


__all__ = [
    "ScanReportPaths",
    "build_scan_context",
    "build_scan_report",
    "build_target_context",
    "default_config_path",
    "ensure_output_path",
    "execute_scan",
    "resolve_config_path",
    "run_scan",
    "write_scan_reports",
]
