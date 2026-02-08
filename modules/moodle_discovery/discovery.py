from pathlib import Path
import re
import logging
from typing import Dict, Any, List

from core.context import ScanContext

logger = logging.getLogger("modules.moodle_discovery")


class MoodleDiscovery:
    @staticmethod
    def run(ctx: ScanContext) -> Dict[str, Any]:
        """Recursively find Moodle installations under `ctx.root`.

        Returns a dict with key `moodle` containing a list of discovered instances:
          {"moodle": [ {"root": "...", "version": "...", "plugins": [], "wwwroot": "..."}, ... ] }

                Heuristics:
                - Search recursively for `config.php` files only; `version.php` is only
                    considered if it exists in the same directory as a `config.php`.
                - Validate candidate by checking `$CFG->wwwroot` in `config.php` when present.
                - Extract `$release` or `$version` from `version.php` when present in the same dir.
        """
        root = Path(ctx.root)
        instances: List[Dict[str, Any]] = []

        # Соберите каталоги-кандидаты, содержащие config.php (recursively).
        candidates = set()
        try:
            for cfg in root.rglob("config.php"):
                candidates.add(cfg.parent)
        except Exception:
            logger.info("Error while scanning for config.php")

        
        # Функция для извлечения wwwroot из config.php. Ищем строку вида $CFG->wwwroot = '...';
        def extract_wwwroot(cfg_path: Path):
            try:
                txt = cfg_path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                return None
            m = re.search(r"\$CFG->wwwroot\s*=\s*['\"]([^'\"]+)['\"]", txt)
            return m.group(1).strip() if m else None

        # Функция для извлечения версии из version.php. Ищем строки вида $release = '...'; или $version = '...';
        def extract_version(ver_path: Path):
            try:
                txt = ver_path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                return None
            m = re.search(r"\$release\s*=\s*'([^']+)'", txt)
            if not m:
                m = re.search(r'\$release\s*=\s*"([^"]+)"', txt)
            if not m:
                m = re.search(r"\$version\s*=\s*'([^']+)'", txt)
            if not m:
                m = re.search(r'\$version\s*=\s*"([^"]+)"', txt)
            return m.group(1).strip() if m else None

        # Проверка на валидность установки Moodle и извлечение данных.
        # Правило №1: считаем кандидатом только те каталоги, где рядом с config.php есть version.php.
        # Правило №2: каталог должен содержать хотя бы 2 из характерных директорий Moodle (admin, lib, mod).
        for candidate in sorted(candidates):
            cfg_file = candidate / "config.php"
            ver_file = candidate / "version.php"

            # Rule #1: require version.php next to config.php
            if not ver_file.exists():
                logger.info(f"Skipping {candidate}: version.php not found next to config.php")
                continue

            # Rule #2: require at least 2 characteristic directories
            characteristic = ["admin", "lib", "mod"]
            found_dirs = sum(1 for d in characteristic if (candidate / d).is_dir())
            if found_dirs < 2:
                logger.info(f"Skipping {candidate}: only {found_dirs} characteristic dirs found")
                continue

            # Extract data
            wwwroot = extract_wwwroot(cfg_file) if cfg_file.exists() else None
            version = extract_version(ver_file)

            inst = {
                "root": str(candidate),
                "version": version,
                "plugins": [],
                "wwwroot": wwwroot,
            }
            logger.info(f"Discovered Moodle at {candidate} (version={version}, wwwroot={wwwroot})")
            instances.append(inst)

        return {"moodle": instances}

