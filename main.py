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
from typing import Any, Dict

from core.config_loader import load_config_yaml
from core.context import ScanContext
from core.models import Result
from core.scanner import create_scanner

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
        parent.mkdir(parents=True, exist_ok=True)
    return p


def main(argv=None) -> int:
    # Парсим аргументы командной строки.
    parser = argparse.ArgumentParser(description="Scanner CLI entry point")
    parser.add_argument("--host", required=True, help="Target host to scan")
    parser.add_argument("--root", required=True, help="Root path to scan")
    parser.add_argument("--output", required=False, default="runtime/reports", help="Output file or directory for results")
    args = parser.parse_args(argv)

    # Проверяем, что --root существует и это директория.
    root = Path(args.root).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        logger.error(f"--root must be an existing directory: {root}")
        return 2

    # Подготавливаем путь для сохранения результата.
    output = ensure_output_path(Path(args.output).expanduser())

    # Загружаем конфиг сканера и сохраняем путь в контекст (его использует cms_registry).
    config_path = (Path("config") / "scanner.yml").resolve()
    config = load_config_yaml(config_path)

    # Собираем контекст для сканера и модулей.
    ctx = ScanContext(host=args.host, root=root, config=config, config_path=config_path)

    # Создаём сканер (реальный или заглушку) и запускаем.
    scanner = create_scanner()

    # Предпочитаем run(), иначе пробуем scan() (если реализация сканера другая).
    try:
        if hasattr(scanner, "run"):
            result = scanner.run(ctx)
        elif hasattr(scanner, "scan"):
            result = scanner.scan(ctx)
        else:
            logger.error("Scanner has no run/scan method")
            return 4
    except Exception as exc:
        logger.error(f"Scanner raised an exception: {exc}")
        return 5

    # Проверяем, что сканер вернул ожидаемый тип результата.
    if not isinstance(result, Result):
        logger.error("Scanner must return a core.result.Result instance")
        return 4

    # Сохраняем результат в JSON.
    data = result.to_json()
    try:
        with output.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        logger.info(f"Saved result to {output}")
    except Exception as exc:
        logger.error(f"Failed to write result to {output}: {exc}")
        return 3

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
