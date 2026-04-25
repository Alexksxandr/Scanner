"""CLI entry point for the scanner."""

from __future__ import annotations

import argparse
import logging

from core.exceptions import (
    ScannerError,
    ScannerRuntimeError,
)
from core.scan_service import run_scan, write_scan_reports

logger = logging.getLogger("scanner_cli")
logging.basicConfig(level=logging.INFO, format="%(message)s")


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


def main(argv=None) -> int:
    try:
        parser = _build_parser()
        args = parser.parse_args(argv)

        result = run_scan(
            host=args.host,
            root=args.root,
            container=args.container,
            config_path=args.config,
        )
        paths = write_scan_reports(result, args.output)
    except ScannerError as exc:
        logger.error(str(exc))
        return exc.exit_code
    except Exception as exc:
        err = ScannerRuntimeError("Scanner raised an exception", cause=exc)
        logger.error(str(err))
        return err.exit_code

    logger.info(f"Saved result to {paths.json_output_path}")
    if paths.html_output_path is not None:
        logger.info(f"Saved HTML report to {paths.html_output_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
