from __future__ import annotations

import logging
import re
from typing import Any, Dict, List

from core.context import ScanContext
from core.filesystem import join_target_path, parent_target_path

logger = logging.getLogger("inventory.cms.moodle.discovery")


class MoodleDiscovery:
    @staticmethod
    def run(ctx: ScanContext) -> Dict[str, Any]:
        """Recursively find Moodle installations under ctx.root using ctx.fs."""

        root = str(ctx.root)
        fs = ctx.fs
        instances: List[Dict[str, Any]] = []
        candidates: set[str] = set()

        if fs is None:
            return {"moodle": []}

        try:
            for entry in fs.walk(root):
                for filename in entry.filenames:
                    if filename == "config.php":
                        candidates.add(entry.dirpath)
        except Exception as exc:
            logger.info(f"Error while scanning for config.php: {exc}")

        def extract_wwwroot(cfg_path: str) -> str | None:
            try:
                txt = fs.read_text(cfg_path, encoding="utf-8", errors="ignore")
            except Exception:
                return None
            match = re.search(r"\$CFG->wwwroot\s*=\s*['\"]([^'\"]+)['\"]", txt)
            return match.group(1).strip() if match else None

        def extract_version(ver_path: str) -> str | None:
            try:
                txt = fs.read_text(ver_path, encoding="utf-8", errors="ignore")
            except Exception:
                return None

            for pattern in (
                r"\$release\s*=\s*'([^']+)'",
                r'\$release\s*=\s*"([^"]+)"',
                r"\$version\s*=\s*'([^']+)'",
                r'\$version\s*=\s*"([^"]+)"',
            ):
                match = re.search(pattern, txt)
                if match:
                    return match.group(1).strip()
            return None

        characteristic = ["admin", "lib", "mod"]
        for candidate in sorted(candidates):
            cfg_file = join_target_path(candidate, "config.php")
            ver_file = join_target_path(candidate, "version.php")

            if not fs.exists(ver_file):
                logger.info(f"Skipping {candidate}: version.php not found next to config.php")
                continue

            found_dirs = sum(1 for dirname in characteristic if fs.is_dir(join_target_path(candidate, dirname)))
            if found_dirs < 2:
                logger.info(f"Skipping {candidate}: only {found_dirs} characteristic dirs found")
                continue

            wwwroot = extract_wwwroot(cfg_file) if fs.exists(cfg_file) else None
            version = extract_version(ver_file)
            root_path = parent_target_path(cfg_file)

            inst = {
                "root": root_path,
                "version": version,
                "plugins": [],
                "wwwroot": wwwroot,
            }
            logger.info(f"Discovered Moodle at {root_path} (version={version}, wwwroot={wwwroot})")
            instances.append(inst)

        return {"moodle": instances}


__all__ = ["MoodleDiscovery"]
