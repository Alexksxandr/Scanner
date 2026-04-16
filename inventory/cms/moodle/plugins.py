from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Dict, List, Optional

from core.context import ScanContext
from core.filesystem import FilesystemAdapter, LocalFilesystemAdapter, join_target_path, parent_target_path
from inventory.cms.moodle.inventory import MoodlePluginsSource

logger = logging.getLogger("inventory.cms.moodle.plugins")


class MoodlePluginInventory:
    @staticmethod
    def _parse_version_file(version_path: str | Path, fs: FilesystemAdapter | None = None) -> Dict[str, Optional[str]]:
        res = {"component": None, "version": None, "requires": None, "maturity": None, "release": None}
        try:
            if fs is None:
                txt = Path(version_path).read_text(encoding="utf-8", errors="ignore")
            else:
                txt = fs.read_text(str(version_path), encoding="utf-8", errors="ignore")
        except Exception:
            return res

        def _find(patterns: list[str]) -> Optional[str]:
            for pattern in patterns:
                match = re.search(pattern, txt)
                if match:
                    return match.group(1).strip()
            return None

        res["component"] = _find([r"\$plugin->component\s*=\s*'([^']+)'", r'\$plugin->component\s*=\s*"([^"]+)"'])
        res["version"] = _find([r"\$plugin->version\s*=\s*([0-9]+)", r"\$plugin->version\s*=\s*'([^']+)'", r'\$plugin->version\s*=\s*"([^"]+)"'])
        res["requires"] = _find([r"\$plugin->requires\s*=\s*([0-9]+)", r"\$plugin->requires\s*=\s*'([^']+)'", r'\$plugin->requires\s*=\s*"([^"]+)"'])
        res["maturity"] = _find([r"\$plugin->maturity\s*=\s*([A-Z_]+)", r"\$plugin->maturity\s*=\s*'([^']+)'", r'\$plugin->maturity\s*=\s*"([^"]+)"'])
        res["release"] = _find([r"\$plugin->release\s*=\s*'([^']+)'", r'\$plugin->release\s*=\s*"([^"]+)"'])
        return res

    @classmethod
    def inventory(cls, moodle_root: str, ctx: ScanContext | None = None) -> List[Dict[str, Optional[str]]]:
        fs = ctx.fs if ctx is not None and ctx.fs is not None else LocalFilesystemAdapter()
        executor = ctx.executor if ctx is not None else None

        contrib: list[str] = []
        core: list[str] = []

        src = MoodlePluginsSource(moodle_root, fs=fs, executor=executor)
        try:
            source_data = src.fetch_all_three()
            contrib_data = source_data.get("contrib")
            if isinstance(contrib_data, dict):
                contrib = list(contrib_data.get("parsed") or [])
            core_data = source_data.get("core")
            if isinstance(core_data, list):
                core = list(core_data)
        except Exception as exc:
            logger.info(f"MoodlePluginsSource.fetch_all_three failed: {exc}")

        if not contrib and not core:
            data_dir = Path("runtime") / "scans"
            contrib, core = cls._load_saved_plugin_lists(data_dir)

        mapping: Dict[str, Dict[str, Optional[str]]] = {}
        try:
            for entry in fs.walk(str(moodle_root)):
                for filename in entry.filenames:
                    if filename != "version.php":
                        continue

                    version_path = join_target_path(entry.dirpath, filename)
                    component_dir = parent_target_path(version_path)
                    if str(component_dir).rstrip("/\\") == str(moodle_root).rstrip("/\\"):
                        continue

                    parsed = cls._parse_version_file(version_path, fs=fs)
                    comp = parsed.get("component")
                    if comp:
                        mapping[comp] = {
                            "path": component_dir,
                            "version": parsed.get("version"),
                            "requires": parsed.get("requires"),
                            "component": comp,
                            "maturity": parsed.get("maturity"),
                            "release": parsed.get("release"),
                        }
        except Exception as exc:
            logger.info(f"Error scanning version.php: {exc}")

        combined: list[str] = []
        seen: set[str] = set()
        for comp in (core + contrib):
            if comp in seen:
                continue
            seen.add(comp)
            combined.append(comp)

        out: List[Dict[str, Optional[str]]] = []
        for comp in combined:
            info = mapping.get(comp)
            classification = "core" if comp in core else ("additional" if comp in contrib else "unknown")
            component_type, component_name = cls._split_component(comp)
            if info:
                payload: Dict[str, Optional[str]] = {
                    "type": component_type,
                    "name": component_name,
                    "path": info.get("path"),
                    "version": info.get("version"),
                    "requires": info.get("requires"),
                    "component": info.get("component"),
                    "maturity": info.get("maturity"),
                    "classification": classification,
                }
                if info.get("release") is not None:
                    payload["release"] = info.get("release")
            else:
                payload = {
                    "type": component_type,
                    "name": component_name,
                    "path": None,
                    "version": None,
                    "requires": None,
                    "component": comp,
                    "maturity": None,
                    "classification": classification,
                }
            out.append(payload)

        return out

    @staticmethod
    def _split_component(component: str) -> tuple[Optional[str], Optional[str]]:
        if component and "_" in component:
            component_type, component_name = component.split("_", 1)
            return component_type, component_name
        return None, component or None

    @staticmethod
    def _load_saved_plugin_lists(data_dir: Path) -> tuple[list[str], list[str]]:
        contrib: list[str] = []
        core: list[str] = []
        try:
            contrib_file = data_dir / "contrib.json"
            if contrib_file.exists():
                contrib = json.loads(contrib_file.read_text(encoding="utf-8")).get("parsed", [])
        except Exception:
            contrib = []
        try:
            core_file = data_dir / "core.json"
            if core_file.exists():
                core = json.loads(core_file.read_text(encoding="utf-8")).get("parsed", [])
        except Exception:
            core = []
        return contrib, core
