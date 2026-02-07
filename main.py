import argparse
import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict
from core.result import Result
from core.context import ScanContext
from core.scanner import create_scanner

# Логгер для CLI, отдельный от логгера внутри core.scanner, чтобы не мешать внутренним сообщениям реализации сканера. CLI логирует только высокоуровневые события и ошибки.
logger = logging.getLogger("scanner_cli")
logging.basicConfig(level=logging.INFO, format="%(message)s")

# загружаем конфиг из config/scanner.yml, если есть, иначе используем пустой словарь
def load_config_yaml(path: Path) -> Dict[str, Any]:
    if not path.exists():
        logger.info(f"Config file not found at {path}, using empty config")
        return {}
    try:
        import yaml

        with path.open("r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        # Fallback: parse very simple key: value pairs
        cfg: Dict[str, Any] = {}
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if ":" in line:
                    k, v = line.split(":", 1)
                    cfg[k.strip()] = v.strip()
        return cfg


@dataclass
class _LocalPlaceholder:
    pass

# Проверяем путь --output: если это директория, сохраняем результат в output/scan_result.json внутри нее, если это файл - сохраняем напрямую. Создаем родительские директории при необходимости.
def ensure_output_path(p: Path) -> Path:
    if p.exists() and p.is_dir():
        # create default filename
        return p / "scan_result.json"
    parent = p.parent
    if parent and not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
    return p


def main(argv=None) -> int:
    # Парсим аргументы командной строки
    parser = argparse.ArgumentParser(description="Scanner CLI entry point")
    parser.add_argument("--host", required=True, help="Target host to scan")
    parser.add_argument("--root", required=True, help="Root path to scan")
    parser.add_argument("--output", required=False, default="output/scan_result.json", help="Output file or directory for results")
    args = parser.parse_args(argv)

    # Проверяем, что --root существует и является директорией
    root = Path(args.root).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        logger.error(f"--root must be an existing directory: {root}")
        return 2
    
    # Проверяем и подготавливаем путь для сохранения результатов
    output = Path(args.output).expanduser()
    output = ensure_output_path(output)

    # Загружаем конфиг для сканера из config/scanner.yml, если он есть
    config_path = Path("config") / "scanner.yml"
    config = load_config_yaml(config_path)

    # Создаем контекст для сканера
    ctx = ScanContext(host=args.host, root=root, config=config)

    # Создание и запуск сканера
    scanner = create_scanner()

    # Prefer run(), fallback to scan()
    result = None
    try:
        if hasattr(scanner, "run"):
            result = scanner.run(ctx)
        elif hasattr(scanner, "scan"):
            result = scanner.scan(ctx)
        else:
            logger.error("Scanner has no run/scan method")
            return 4
    except Exception as e:
        logger.error(f"Scanner raised an exception: {e}")
        return 5

    # Проверяем, что результат - это экземпляр core.result.Result
    if not isinstance(result, Result):
        logger.error("Scanner must return a core.result.Result instance")
        return 4

    data = result.to_json()

    # Save as JSON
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
