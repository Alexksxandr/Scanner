from pathlib import Path
import re
import logging
from typing import List, Dict, Optional

logger = logging.getLogger("modules.moodle_inventory")


class MoodlePluginInventory:
    """Inventory Moodle plugins under a Moodle webroot.

    Usage:
        plugins = MoodlePluginInventory.inventory(moodle_root)
    Returns a list of plugin dicts with fields: type, name, path, version, requires, component, maturity
    """

    # mapping plugin type -> relative path (glob root)
    PLUGIN_PATHS = {
        "mod": "mod",
        "block": "blocks",
        "local": "local",
        "theme": "theme",
        "auth": "auth",
        "enrol": "enrol",
        "tool": Path("admin") / "tool",
        "report": "report",
    }

    @staticmethod
    def _parse_version_file(version_path: Path) -> Dict[str, Optional[str]]:
        res = {"component": None, "version": None, "requires": None, "maturity": None}
        try:
            txt = version_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return res

        def _find(patterns):
            for p in patterns:
                m = re.search(p, txt)
                if m:
                    return m.group(1).strip()
            return None

        res["component"] = _find([r"\$plugin->component\s*=\s*'([^']+)'", r'\$plugin->component\s*=\s*"([^\"]+)"'])
        res["version"] = _find([r"\$plugin->version\s*=\s*([0-9]+)", r"\$plugin->version\s*=\s*'([^']+)'", r'\$plugin->version\s*=\s*"([^\"]+)"'])
        res["requires"] = _find([r"\$plugin->requires\s*=\s*([0-9]+)", r"\$plugin->requires\s*=\s*'([^']+)'", r'\$plugin->requires\s*=\s*"([^\"]+)"'])
        res["maturity"] = _find([r"\$plugin->maturity\s*=\s*([A-Z_]+)", r"\$plugin->maturity\s*=\s*'([^']+)'", r'\$plugin->maturity\s*=\s*"([^\"]+)"'])
        return res

    @classmethod
    def inventory(cls, moodle_root: str) -> List[Dict[str, Optional[str]]]:
        root = Path(moodle_root)
        plugins: List[Dict[str, Optional[str]]] = []

        if not root.exists() or not root.is_dir():
            logger.info(f"Moodle root does not exist: {root}")
            return plugins

        # Обход типов плагинов 
        for ptype, rel in cls.PLUGIN_PATHS.items():
            base = root / rel
            if not base.exists() or not base.is_dir():
                continue

            # For tool plugins the layout is admin/tool/<name>
            try:
                # Обход плагинов каждого типа
                for child in sorted(base.iterdir()):
                    if not child.is_dir():
                        continue

                    # Для tool, child это plugin_dir
                    plugin_dir = child

                    # version.php should be inside plugin_dir
                    # Парсинг version.php
                    version_file = plugin_dir / "version.php"
                    parsed = None
                    if version_file.exists():
                        parsed = cls._parse_version_file(version_file)

                    plugin = {
                        "type": ptype,
                        "name": plugin_dir.name,
                        "path": str(plugin_dir),
                        "version": parsed.get("version") if parsed else None,
                        "requires": parsed.get("requires") if parsed else None,
                        "component": parsed.get("component") if parsed else None,
                        "maturity": parsed.get("maturity") if parsed else None,
                    }
                    plugins.append(plugin)
            except Exception:
                logger.info(f"Failed to iterate plugin dir: {base}")

        return plugins
