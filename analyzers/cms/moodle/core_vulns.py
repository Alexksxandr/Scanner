from __future__ import annotations

"""Analyzer для проверки уязвимостей Moodle core по локальной advisory DB."""

from collections import Counter
from pathlib import Path
from typing import List

from analyzers.common.config import get_analyzer_config
from analyzers.common.vuln_targets import vulnerability_target_from_instance
from core.context import ScanContext
from core.models import Finding, Instance, Result
from core.vuln_contract import VulnerabilityMatch
from core.vuln_findings import finding_from_vulnerability_match
from storage.vulns.matcher import match_target_against_records
from storage.vulns.sources.moodle.nvd_core_db import (
    BUNDLED_CORE_ADVISORY_DB_PATH,
    load_core_records,
)

DEFAULT_SOURCE_NAME = "nvd-moodle-core-db"
_SUMMARY_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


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


def _summary_message(installed_version: str, count_total: int) -> str:
    noun = "match" if count_total == 1 else "matches"
    return (
        f"Moodle core vulnerability summary: {count_total} {noun} found "
        f"for installed version {installed_version}"
    )


def _summary_severity(by_severity: Counter[str]) -> str:
    for severity in _SUMMARY_SEVERITY_ORDER:
        if by_severity.get(severity, 0):
            return severity
    return "info"


def _ordered_severity_counts(by_severity: Counter[str]) -> dict[str, int]:
    return {
        severity: by_severity[severity]
        for severity in _SUMMARY_SEVERITY_ORDER
        if by_severity.get(severity, 0)
    }


def _summary_finding_for_matches(matches: list[VulnerabilityMatch], advisory_source: str) -> Finding | None:
    if not matches:
        return None

    by_severity: Counter[str] = Counter()
    advisory_ids: set[str] = set()

    for match in matches:
        by_severity[match.record.severity] += 1
        advisory_ids.add(match.record.advisory_id)

    installed_version = str(matches[0].target.installed_version)
    instance_root = str(matches[0].target.instance_root)

    return Finding(
        id="MOODLE-CORE-VULNS-SUMMARY",
        kind="vuln",
        message=_summary_message(installed_version, len(matches)),
        severity=_summary_severity(by_severity),
        instance_root=instance_root,
        component_name="core",
        metadata={
            "installed_version": installed_version,
            "count_total": len(matches),
            "count_unique_cves": len(advisory_ids),
            "by_severity": _ordered_severity_counts(by_severity),
            "advisory_source": advisory_source,
        },
    )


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

            summary = _summary_finding_for_matches(matches, source_name)
            if summary is not None:
                findings.append(summary)

        return findings


__all__ = ["CoreVulnerabilitiesAnalyzer", "DEFAULT_SOURCE_NAME"]
