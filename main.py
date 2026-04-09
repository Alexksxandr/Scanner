"""CLI точка входа для запуска сканера.

Задачи этого файла:
- прочитать аргументы командной строки (--host/--root/--output)
- загрузить конфиг из `config/scanner.yml`
- собрать `ScanContext` и запустить сканер
- сохранить результат (`Result`) в JSON-файл
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from core.config_loader import load_config_yaml
from core.context import ScanContext
from core.exceptions import (
    InvalidRootError,
    OutputWriteError,
    ScannerContractError,
    ScannerError,
    ScannerRuntimeError,
)
from core.models import Result
from core.scanner import create_scanner
from reporting.html_report import build_html_report, html_report_path_for
from reporting.json_report import build_json_report

# Логгер для CLI (отдельно от логгеров в core/*), чтобы разделять вывод по слоям.
logger = logging.getLogger("scanner_cli")
logging.basicConfig(level=logging.INFO, format="%(message)s")


def ensure_output_path(p: Path) -> Path:
    """Нормализует `--output`.

    - Если `--output` указывает на директорию, сохраняем в `<dir>/scan_result.json`.
    - Если `--output` указывает на файл, сохраняем прямо в него.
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


def main(argv=None) -> int:
    try:
        # Парсим аргументы командной строки.
        parser = argparse.ArgumentParser(description="Scanner CLI entry point")
        parser.add_argument("--host", required=True, help="Target host to scan")
        parser.add_argument("--root", required=True, help="Root path to scan")
        parser.add_argument("--output", required=False, default="runtime/reports/scan_result.json", help="Output file or directory for results")
        parser.add_argument(
            "--config",
            required=False,
            default=None,
            help="Optional path to scanner YAML config (defaults to config/scanner.yml)",
        )
        args = parser.parse_args(argv)

        # Проверяем, что --root существует и это директория (и что есть права хотя бы на чтение).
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
            # Не делаем это фатальным: часть FS может быть недоступна, но сканер всё равно попробует.
            pass

        # Подготавливаем путь для сохранения результата.
        output = ensure_output_path(Path(args.output).expanduser())

        # Загружаем конфиг сканера и сохраняем путь в контекст (его использует cms_registry).
        # Конфиг ищем относительно файла `main.py`, а не относительно CWD,
        # чтобы CLI корректно работал при запуске из другой директории.
        project_root = Path(__file__).resolve().parent
        if args.config:
            config_path = Path(args.config).expanduser().resolve()
        else:
            config_path = (project_root / "config" / "scanner.yml").resolve()
        try:
            config = load_config_yaml(config_path)
        except Exception as exc:
            # Логически это ошибка "контракта" запуска (не можем получить конфиг),
            # а не runtime-ошибка сканера.
            raise ScannerContractError(
                "Failed to load scanner config",
                cause=exc,
                context={"config_path": str(config_path)},
            ) from exc

        # Собираем контекст для сканера и модулей.
        ctx = ScanContext(host=args.host, root=root, config=config, config_path=config_path)

        # Создаём сканер (реальный или заглушку) и запускаем.
        scanner = create_scanner()

        # Предпочитаем run(), иначе пробуем scan() (если реализация сканера другая).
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

    # Проверяем, что сканер вернул ожидаемый тип результата.
    if not isinstance(result, Result):
        err = ScannerContractError("Scanner must return a core.models.Result instance", context={"type": str(type(result))})
        logger.error(str(err))
        return err.exit_code

    # Сохраняем результат в JSON.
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
