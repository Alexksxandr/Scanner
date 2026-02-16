from pathlib import Path
import logging
import re
from typing import Any, Dict, List

from core.context import ScanContext

logger = logging.getLogger("inventory.cms.moodle.discovery")


class MoodleDiscovery:
    @staticmethod
    def run(ctx: ScanContext) -> Dict[str, Any]:
        """Рекурсивно ищет установки Moodle внутри `ctx.root`.

        Возвращает словарь с ключом `moodle`, который содержит список найденных инстансов:
          {"moodle": [ {"root": "...", "version": "...", "plugins": [], "wwwroot": "..."}, ... ] }

        Логика (эвристики):
        - рекурсивно ищем `config.php` и рассматриваем его директорию как кандидата
        - кандидат принимаем только если рядом есть `version.php`
        - дополнительно проверяем, что в директории есть хотя бы 2 "характерные" папки Moodle
          (admin/lib/mod), чтобы отсеять ложные совпадения
        - из `config.php` пытаемся извлечь `$CFG->wwwroot`
        - из `version.php` пытаемся извлечь `$release` или `$version`
        """
        root = Path(ctx.root)
        instances: List[Dict[str, Any]] = []

        candidates = set()
        try:
            # Собираем директории-кандидаты по наличию config.php (рекурсивно).
            for cfg in root.rglob("config.php"):
                candidates.add(cfg.parent)
        except Exception:
            logger.info("Error while scanning for config.php")

        def extract_wwwroot(cfg_path: Path):
            try:
                txt = cfg_path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                return None
            # Ищем строку вида: $CFG->wwwroot = '...';
            m = re.search(r"\$CFG->wwwroot\s*=\s*['\"]([^'\"]+)['\"]", txt)
            return m.group(1).strip() if m else None

        def extract_version(ver_path: Path):
            try:
                txt = ver_path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                return None
            # В разных версиях встречается `$release` или `$version`, в одинарных/двойных кавычках.
            m = re.search(r"\$release\s*=\s*'([^']+)'", txt)
            if not m:
                m = re.search(r'\$release\s*=\s*"([^"]+)"', txt)
            if not m:
                m = re.search(r"\$version\s*=\s*'([^']+)'", txt)
            if not m:
                m = re.search(r'\$version\s*=\s*"([^"]+)"', txt)
            return m.group(1).strip() if m else None

        characteristic = ["admin", "lib", "mod"]
        for candidate in sorted(candidates):
            cfg_file = candidate / "config.php"
            ver_file = candidate / "version.php"

            if not ver_file.exists():
                logger.info(f"Skipping {candidate}: version.php not found next to config.php")
                continue

            # Минимальная проверка структуры Moodle.
            found_dirs = sum(1 for d in characteristic if (candidate / d).is_dir())
            if found_dirs < 2:
                logger.info(f"Skipping {candidate}: only {found_dirs} characteristic dirs found")
                continue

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


__all__ = ["MoodleDiscovery"]
