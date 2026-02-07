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
        - Search recursively for `config.php` and `version.php` files.
        - Validate candidate by checking `$CFG->wwwroot` in `config.php` when present.
        - Extract `$release` or `$version` from `version.php` when present.
        """
        root = Path(ctx.root)
        instances: List[Dict[str, Any]] = []

        # Соберите каталоги-кандидаты, содержащие config.php или version.php 
        candidates = set()
        try:
            for cfg in root.rglob("config.php"):
                candidates.add(cfg.parent)
        except Exception:
            logger.info("Error while scanning for config.php")

        try:
            for ver in root.rglob("version.php"):
                candidates.add(ver.parent)
        except Exception:
            logger.info("Error while scanning for version.php")

        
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

        # Проверка на валидность установки Moodle и извлечение данных. Если нет wwwroot и нет version.php, то это вряд ли валидная установка Moodle, пропускаем.
        for candidate in sorted(candidates):
            cfg_file = candidate / "config.php"
            ver_file = candidate / "version.php"

            wwwroot = None
            if cfg_file.exists():
                wwwroot = extract_wwwroot(cfg_file)

           
            if not wwwroot and not ver_file.exists():
                logger.info(f"Skipping {candidate}: missing wwwroot and version.php")
                continue

            version = None
            if ver_file.exists():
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

