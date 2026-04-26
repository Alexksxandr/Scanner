"""Moodle plugin list source.

Runs Moodle's admin/cli/uninstall_plugins.php through the active command
executor and stores raw/parsed plugin lists under runtime/scans.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
import shlex
from typing import Dict, List, Optional

from core.commands import CommandExecutor, LocalCommandExecutor
from core.filesystem import FilesystemAdapter, LocalFilesystemAdapter, join_target_path

logger = logging.getLogger("inventory.cms.moodle.inventory")

PLUGIN_LIST_NAMES: tuple[str, ...] = ("all", "contrib", "core", "missing")
PLUGIN_LIST_SUFFIXES: tuple[str, ...] = (".json", ".txt")


class MoodlePluginsSource:
    """Run uninstall_plugins.php and save all/contrib/missing/core lists."""

    def __init__(
        self,
        moodle_root: str,
        php_cmd: str = "php",
        script_rel: str = "admin/cli/uninstall_plugins.php",
        data_dir: str = "runtime/scans",
        fs: FilesystemAdapter | None = None,
        executor: CommandExecutor | None = None,
    ):
        self.moodle_root = str(moodle_root)
        self.php_cmd = php_cmd
        self.script_rel = script_rel.replace("\\", "/")
        self.script = join_target_path(self.moodle_root, *self.script_rel.split("/"))
        self.fs = fs or LocalFilesystemAdapter()
        self.executor = executor or LocalCommandExecutor()
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def _run_script(self, flags: List[str], timeout: int = 30) -> Dict[str, Optional[str]]:
        if not self.fs.exists(self.script):
            msg = f"uninstall_plugins.php not found at {self.script}"
            logger.error(msg)
            return {"returncode": None, "stdout": None, "stderr": msg}

        cmd = [self.php_cmd, self.script_rel] + flags
        logger.info(f"Running: {' '.join(shlex.quote(p) for p in cmd)} (cwd={self.moodle_root})")
        try:
            proc = self.executor.run(cmd, cwd=self.moodle_root, timeout=timeout)
            return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
        except Exception as exc:
            logger.error(f"Failed to run script: {exc}")
            return {"returncode": None, "stdout": None, "stderr": str(exc)}

    @staticmethod
    def _parse_plugin_lines(text: Optional[str]) -> List[str]:
        """Best-effort parser for Moodle plugin component names."""

        if not text:
            return []
        seen = set()
        out: List[str] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            token = line.split()[0].strip()
            token = token.strip('"\'":;,()[]').lower()
            if not token:
                continue
            if token not in seen:
                seen.add(token)
                out.append(token)

        return out

    def _save(self, name: str, raw: Optional[str], parsed: List[str]) -> None:
        txt_path = self.data_dir / f"{name}.txt"
        json_path = self.data_dir / f"{name}.json"
        try:
            if raw is not None:
                txt_path.write_text(raw, encoding="utf-8")
            json_path.write_text(json.dumps({"parsed": parsed}, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as exc:
            logger.error(f"Failed to save plugin data {name}: {exc}")

    def fetch_all(self) -> Dict[str, object]:
        res = self._run_script(["--show-all"])
        parsed = self._parse_plugin_lines(res.get("stdout"))
        self._save("all", res.get("stdout"), parsed)
        return {"raw": res.get("stdout"), "parsed": parsed, "stderr": res.get("stderr")}

    def fetch_contrib(self) -> Dict[str, object]:
        res = self._run_script(["--show-contrib"])
        parsed = self._parse_plugin_lines(res.get("stdout"))
        self._save("contrib", res.get("stdout"), parsed)
        return {"raw": res.get("stdout"), "parsed": parsed, "stderr": res.get("stderr")}

    def fetch_missing(self) -> Dict[str, object]:
        res = self._run_script(["--show-missing"])
        parsed = self._parse_plugin_lines(res.get("stdout"))
        self._save("missing", res.get("stdout"), parsed)
        return {"raw": res.get("stdout"), "parsed": parsed, "stderr": res.get("stderr")}

    @staticmethod
    def compute_core(all_plugins: List[str], contrib: List[str], missing: List[str]) -> List[str]:
        s_all = set(all_plugins or [])
        s_contrib = set(contrib or [])
        s_missing = set(missing or [])
        return sorted(list(s_all - s_contrib - s_missing))

    def fetch_all_three(self) -> Dict[str, object]:
        alld = self.fetch_all()
        contribd = self.fetch_contrib()
        missingd = self.fetch_missing()

        all_parsed = alld.get("parsed") or []
        contrib_parsed = contribd.get("parsed") or []
        missing_parsed = missingd.get("parsed") or []

        core = self.compute_core(list(all_parsed), list(contrib_parsed), list(missing_parsed))
        self._save("core", None, core)

        return {
            "all": alld,
            "contrib": contribd,
            "missing": missingd,
            "core": core,
        }


def cleanup_saved_plugin_lists(data_dir: str | Path = "runtime/scans") -> list[Path]:
    """Remove temporary Moodle plugin list files created during a scan."""

    root = Path(data_dir)
    removed: list[Path] = []
    for name in PLUGIN_LIST_NAMES:
        for suffix in PLUGIN_LIST_SUFFIXES:
            path = root / f"{name}{suffix}"
            try:
                if not path.exists():
                    continue
                path.unlink(missing_ok=True)
            except Exception as exc:
                logger.warning("Failed to remove temporary plugin list %s: %s", path, exc)
                continue
            removed.append(path)
    return removed


__all__ = ["MoodlePluginsSource", "cleanup_saved_plugin_lists"]
