from pathlib import Path
import json
import logging
import re
from typing import Dict, List, Optional

from modules.moodle_inventory.moodle_plugins_source import MoodlePluginsSource

logger = logging.getLogger("modules.moodle_inventory.inventory")


class MoodlePluginInventory:
    """Build detailed plugin inventory using MoodlePluginsSource and version.php parsing.

    Methods:
        inventory(moodle_root: str) -> Dict[str, List[Dict]]

    Returns dict with keys `core` and `contrib` listing plugin objects.
    """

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
        """Return a single list of plugin records. Classification is kept on each item.

        Classification rules:
          - if component listed in core.json -> "core"
          - elif in contrib.json -> "additional"
          - else -> "unknown"
        """
        root = Path(moodle_root)
        src = MoodlePluginsSource(moodle_root)
        # ensure data/plugins has latest lists
        try:
            src.fetch_all_three()
        except Exception as e:
            logger.info(f"MoodlePluginsSource.fetch_all_three failed: {e}")

        data_dir = Path("data") / "plugins"
        contrib_file = data_dir / "contrib.json"
        core_file = data_dir / "core.json"

        contrib = []
        core = []
        try:
            if contrib_file.exists():
                contrib = json.loads(contrib_file.read_text(encoding="utf-8")).get("parsed", [])
        except Exception:
            contrib = []
        try:
            if core_file.exists():
                core = json.loads(core_file.read_text(encoding="utf-8")).get("parsed", [])
        except Exception:
            core = []

        # Build mapping component -> version.php info by scanning filesystem
        mapping: Dict[str, Dict[str, Optional[str]]] = {}
        try:
            for ver in root.rglob("version.php"):
                # skip moodle root version.php
                try:
                    if ver.parent.resolve() == root.resolve():
                        continue
                except Exception:
                    pass
                parsed = cls._parse_version_file(ver)
                comp = parsed.get("component")
                if comp:
                    mapping[comp] = {
                        "path": str(ver.parent),
                        "version": parsed.get("version"),
                        "requires": parsed.get("requires"),
                        "component": comp,
                        "maturity": parsed.get("maturity"),
                    }
        except Exception as e:
            logger.info(f"Error scanning version.php: {e}")

        # combine components preserving priority: core over contrib
        combined = []
        seen = set()
        for comp in (core + contrib):
            if comp in seen:
                continue
            seen.add(comp)
            combined.append(comp)

        out: List[Dict[str, Optional[str]]] = []
        for comp in combined:
            info = mapping.get(comp)
            classification = "core" if comp in core else ("additional" if comp in contrib else "unknown")
            if info:
                p = {
                    "type": comp.split("_", 1)[0] if comp and "_" in comp else None,
                    "name": comp.split("_", 1)[1] if comp and "_" in comp else (comp or None),
                    "path": info.get("path"),
                    "version": info.get("version"),
                    "requires": info.get("requires"),
                    "component": info.get("component"),
                    "maturity": info.get("maturity"),
                    "classification": classification,
                }
            else:
                p = {
                    "type": comp.split("_", 1)[0] if comp and "_" in comp else None,
                    "name": comp.split("_", 1)[1] if comp and "_" in comp else (comp or None),
                    "path": None,
                    "version": None,
                    "requires": None,
                    "component": comp,
                    "maturity": None,
                    "classification": classification,
                }
            out.append(p)

        return out
