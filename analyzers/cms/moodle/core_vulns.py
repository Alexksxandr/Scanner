from __future__ import annotations

"""Analyzer для проверки уязвимостей Moodle core по локальной advisory DB."""

from pathlib import Path
from typing import List

from analyzers.common.config import get_analyzer_config
from analyzers.common.vuln_targets import vulnerability_target_from_instance
from core.context import ScanContext
from core.models import Finding, Instance, Result
from core.vuln_findings import finding_from_vulnerability_match
from storage.vulns.matcher import match_target_against_records
from storage.vulns.sources.moodle.nvd_core_db import (
    BUNDLED_CORE_ADVISORY_DB_PATH,
    load_core_records,
)

DEFAULT_SOURCE_NAME = "nvd-moodle-core-db"


def _moodle_instances(result: Result) -> list[Instance]:
    instances = (result.cms_data or {}).get("moodle", [])
    return list(instances) if isinstance(instances, list) else []


def _resolve_advisory_db_path(ctx: ScanContext, raw_path: object) -> Path:
    if raw_path is None or not str(raw_path).strip():
        return BUNDLED_CORE_ADVISORY_DB_PATH

    path = Path(str(raw_path).strip()).expanduser()
    if path.is_absolute():
        return path.resolve()

    config_path = getattr(ctx, "config_path", None)
    if isinstance(config_path, Path):
        config_dir = config_path.resolve().parent
        candidates: list[Path] = []

        if config_dir.name == "config":
            candidates.append((config_dir.parent / path).resolve())
        candidates.append((config_dir / path).resolve())
        candidates.append((Path.cwd() / path).resolve())

        for candidate in candidates:
            if candidate.exists():
                return candidate
        return candidates[0]

    return (Path.cwd() / path).resolve()


class CoreVulnerabilitiesAnalyzer:
    """Проверяет версии Moodle core против локальной advisory DB."""

    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
        moodle_instances = _moodle_instances(result)
        if not moodle_instances:
            return []

        cfg = get_analyzer_config(ctx, "core_vulns")
        advisory_db_path = _resolve_advisory_db_path(ctx, cfg.get("advisory_db_path"))
        source_name = str(cfg.get("source_name", DEFAULT_SOURCE_NAME) or "").strip() or DEFAULT_SOURCE_NAME

        records = load_core_records(advisory_db_path, source=source_name)
        findings: list[Finding] = []

        for instance in moodle_instances:
            target = vulnerability_target_from_instance(instance)
            if target is None:
                continue

            matches = match_target_against_records(target, records)
            findings.extend(finding_from_vulnerability_match(match) for match in matches)

        return findings


__all__ = ["CoreVulnerabilitiesAnalyzer", "DEFAULT_SOURCE_NAME"]
