"""CLI entry point for the scanner."""

from __future__ import annotations

import argparse
import json
import logging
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
from reporting.html_report import build_html_report, html_report_path_for
from reporting.json_report import build_json_report

logger = logging.getLogger("scanner_cli")
logging.basicConfig(level=logging.INFO, format="%(message)s")


def ensure_output_path(p: Path) -> Path:
    """Normalize --output.

    If --output points to an existing directory, write scan_result.json inside it.
    Otherwise treat --output as the destination JSON file.
    """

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


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scanner CLI entry point")
    parser.add_argument("--host", required=False, default=None, help="Target host to scan")
    parser.add_argument("--root", required=True, help="Root path to scan")
    parser.add_argument("--container", required=False, default=None, help="Docker container name or ID to scan")
    parser.add_argument(
        "--output",
        required=False,
        default="runtime/reports/scan_result.json",
        help="Output file or directory for results",
    )
    parser.add_argument(
        "--config",
        required=False,
        default=None,
        help="Optional path to scanner YAML config (defaults to config/scanner.yml)",
    )
    return parser


def _build_target_context(args: argparse.Namespace) -> dict[str, Any]:
    container_name = str(args.container or "").strip()
    if container_name:
        explicit_host = str(args.host or "").strip()
        root = normalize_container_path(args.root)
        if not root.startswith("/"):
            raise InvalidRootError(
                "--root must be an absolute path inside the container when --container is used",
                context={"root": args.root, "container": container_name},
            )

        fs = DockerFilesystemAdapter(container_name)
        executor = DockerCommandExecutor(container_name)
        try:
            is_dir = fs.is_dir(root)
        except Exception as exc:
            raise InvalidRootError(
                "Failed to access container --root",
                cause=exc,
                context={"root": root, "container": container_name},
            ) from exc

        if not is_dir:
            raise InvalidRootError(
                "Container --root must be an existing directory",
                context={"root": root, "container": container_name},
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
            "root": root,
            "target_mode": "container",
            "fs": fs,
            "executor": executor,
            "target_metadata": target_metadata,
        }

    if not args.host:
        raise ScannerContractError("--host is required unless --container is provided")

    root = Path(args.root).expanduser().resolve()
    try:
        is_dir = root.exists() and root.is_dir()
    except Exception as exc:
        raise InvalidRootError("Failed to access --root", cause=exc, context={"root": str(root)}) from exc

    if not is_dir:
        raise InvalidRootError("--root must be an existing directory", context={"root": str(root)})

    try:
        next(root.iterdir(), None)
    except PermissionError as exc:
        raise InvalidRootError("No permission to read --root", cause=exc, context={"root": str(root)}) from exc
    except Exception:
        # Non-fatal: scanners may still handle partially accessible trees.
        pass

    return {
        "host": str(args.host).strip(),
        "root": root,
        "target_mode": "local",
        "fs": LocalFilesystemAdapter(),
        "executor": LocalCommandExecutor(),
        "target_metadata": {},
    }


def main(argv=None) -> int:
    try:
        parser = _build_parser()
        args = parser.parse_args(argv)

        target = _build_target_context(args)
        output = ensure_output_path(Path(args.output).expanduser())

        project_root = Path(__file__).resolve().parent
        if args.config:
            config_path = Path(args.config).expanduser().resolve()
        else:
            config_path = (project_root / "config" / "scanner.yml").resolve()

        try:
            config = load_config_yaml(config_path)
        except Exception as exc:
            raise ScannerContractError(
                "Failed to load scanner config",
                cause=exc,
                context={"config_path": str(config_path)},
            ) from exc

        ctx = ScanContext(
            host=target["host"],
            root=target["root"],
            config=config,
            config_path=config_path,
            target_mode=target["target_mode"],
            fs=target["fs"],
            executor=target["executor"],
            target_metadata=target["target_metadata"],
        )

        scanner = create_scanner()
        if hasattr(scanner, "run"):
            result = scanner.run(ctx)
        elif hasattr(scanner, "scan"):
            result = scanner.scan(ctx)
        else:
            raise ScannerContractError("Scanner has no run/scan method")
    except ScannerError as exc:
        logger.error(str(exc))
        return exc.exit_code
    except Exception as exc:
        err = ScannerRuntimeError("Scanner raised an exception", cause=exc)
        logger.error(str(err))
        return err.exit_code

    if not isinstance(result, Result):
        err = ScannerContractError("Scanner must return a core.models.Result instance", context={"type": str(type(result))})
        logger.error(str(err))
        return err.exit_code

    try:
        data = build_json_report(result)
    except Exception as exc:
        err = ScannerContractError("build_json_report(result) failed", cause=exc)
        logger.error(str(err))
        return err.exit_code

    try:
        with output.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        logger.info(f"Saved result to {output}")
    except Exception as exc:
        err = OutputWriteError("Failed to write result", cause=exc, context={"output": str(output)})
        logger.error(str(err))
        return err.exit_code

    try:
        html_output = build_html_report(result, html_report_path_for(output))
        logger.info(f"Saved HTML report to {html_output}")
    except Exception as exc:
        logger.warning(f"Failed to generate HTML report next to {output}: {type(exc).__name__}: {exc}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
