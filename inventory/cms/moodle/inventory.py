"""Источник данных по плагинам Moodle.

Этот модуль запускает штатный скрипт Moodle `admin/cli/uninstall_plugins.php`,
чтобы получить списки плагинов (all/contrib/missing). Затем результаты сохраняются
в `runtime/scans/*.json` и `runtime/scans/*.txt`.

Дальше эти файлы читает `inventory/cms/moodle/plugins.py`, где уже строится
инвентаризация плагинов и сопоставление с `version.php`.
"""

import json
import logging
import shlex
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger("inventory.cms.moodle.inventory")


class MoodlePluginsSource:
    """Запускает uninstall_plugins.php и сохраняет списки плагинов.

    Пример:
        src = MoodlePluginsSource(moodle_root="/var/www/moodle")
        data = src.fetch_all_three()

    Возвращаемая структура содержит сырой вывод (raw) и best-effort парсинг (parsed).
    """

    def __init__(self, moodle_root: str, php_cmd: str = "php", script_rel: str = "admin/cli/uninstall_plugins.php", data_dir: str = "runtime/scans"):
        self.moodle_root = Path(moodle_root)
        self.php_cmd = php_cmd
        self.script = self.moodle_root / script_rel
        # Каталог, куда сохраняем результаты выполнения скрипта (по умолчанию runtime/scans).
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def _run_script(self, flags: List[str], timeout: int = 30) -> Dict[str, Optional[str]]:
        if not self.script.exists():
            msg = f"uninstall_plugins.php not found at {self.script}"
            logger.error(msg)
            return {"returncode": None, "stdout": None, "stderr": msg}

        cmd = [self.php_cmd, str(self.script)] + flags
        logger.info(f"Running: {' '.join(shlex.quote(p) for p in cmd)} (cwd={self.moodle_root})")
        try:
            proc = subprocess.run(cmd, cwd=self.moodle_root, capture_output=True, text=True, timeout=timeout)
            return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
        except Exception as e:
            logger.error(f"Failed to run script: {e}")
            return {"returncode": None, "stdout": None, "stderr": str(e)}

    @staticmethod
    def _parse_plugin_lines(text: Optional[str]) -> List[str]:
        """Best-effort парсер: вытаскивает компоненты плагинов из вывода скрипта.

        Ищет токены, похожие на компоненты Moodle, например `mod_quiz` или `local_myplugin`.
        Возвращает уникальный список с сохранением порядка.
        """
        if not text:
            return []
        seen = set()
        out: List[str] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            # Берём первый токен до пробела.
            token = line.split()[0].strip()
            # Убираем обрамляющую пунктуацию и приводим к нижнему регистру.
            token = token.strip('"\'":;,()[]')
            token = token.lower()
            if not token:
                continue
            if token not in seen:
                seen.add(token)
                out.append(token)

        return out

    def _save(self, name: str, raw: Optional[str], parsed: List[str]):
        txt_path = self.data_dir / f"{name}.txt"
        json_path = self.data_dir / f"{name}.json"
        try:
            if raw is not None:
                txt_path.write_text(raw, encoding="utf-8")
            json_path.write_text(json.dumps({"parsed": parsed}, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as e:
            logger.error(f"Failed to save plugin data {name}: {e}")

    def fetch_all(self) -> Dict[str, List[str]]:
        res = self._run_script(["--show-all"])
        parsed = self._parse_plugin_lines(res.get("stdout"))
        self._save("all", res.get("stdout"), parsed)
        return {"raw": res.get("stdout"), "parsed": parsed, "stderr": res.get("stderr")}

    def fetch_contrib(self) -> Dict[str, List[str]]:
        res = self._run_script(["--show-contrib"])
        parsed = self._parse_plugin_lines(res.get("stdout"))
        self._save("contrib", res.get("stdout"), parsed)
        return {"raw": res.get("stdout"), "parsed": parsed, "stderr": res.get("stderr")}

    def fetch_missing(self) -> Dict[str, List[str]]:
        res = self._run_script(["--show-missing"])
        parsed = self._parse_plugin_lines(res.get("stdout"))
        self._save("missing", res.get("stdout"), parsed)
        return {"raw": res.get("stdout"), "parsed": parsed, "stderr": res.get("stderr")}

    @staticmethod
    def compute_core(all_plugins: List[str], contrib: List[str], missing: List[str]) -> List[str]:
        s_all = set(all_plugins or [])
        s_contrib = set(contrib or [])
        s_missing = set(missing or [])
        core = sorted(list(s_all - s_contrib - s_missing))
        return core

    def fetch_all_three(self) -> Dict[str, Dict]:
        alld = self.fetch_all()
        contribd = self.fetch_contrib()
        missingd = self.fetch_missing()

        all_parsed = alld.get("parsed") or []
        contrib_parsed = contribd.get("parsed") or []
        missing_parsed = missingd.get("parsed") or []

        core = self.compute_core(all_parsed, contrib_parsed, missing_parsed)
        # Сохраняем вычисленный список core-плагинов.
        self._save("core", None, core)

        return {
            "all": alld,
            "contrib": contribd,
            "missing": missingd,
            "core": core,
        }
