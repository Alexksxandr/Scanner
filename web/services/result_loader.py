from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from web.schemas import ResultSummary, ScanRecord

_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_KIND_ORDER: tuple[str, ...] = ("vuln", "misconfig", "suspicious", "web_exposure", "error", "info")


class ResultLoader:
    def load_summary(self, record: ScanRecord) -> ResultSummary:
        json_path = _optional_path(record.json_report_path)
        if json_path is None or not json_path.exists():
            return ResultSummary(available=False, error="JSON report is not available yet.")

        try:
            payload = json.loads(json_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return ResultSummary(available=False, error=f"JSON report is corrupted: {exc}")
        except Exception as exc:
            return ResultSummary(available=False, error=f"Failed to read JSON report: {type(exc).__name__}: {exc}")

        if not isinstance(payload, dict):
            return ResultSummary(available=False, error="JSON report has an unexpected structure.")

        findings = payload.get("findings")
        findings = findings if isinstance(findings, list) else []
        summary_findings = [item for item in findings if _is_summary_finding(item)]
        regular_findings = [item for item in findings if not _is_summary_finding(item)]

        findings_summary = payload.get("findings_summary")
        summary_block = findings_summary if isinstance(findings_summary, dict) else _build_summary_from_findings(regular_findings)

        return ResultSummary(
            available=True,
            result_status=str(payload.get("status") or "unknown"),
            target_mode=str(payload.get("target_mode") or "unknown"),
            result_host=str(payload.get("host") or ""),
            result_root=str(payload.get("root") or ""),
            findings_total=int(summary_block.get("count_total", len(regular_findings)) or 0),
            all_findings_total=len(findings),
            summary_findings_count=len(summary_findings),
            instances_count=len(_flatten_instances(payload.get("cms_data"))),
            severity_counts=_ordered_counts(summary_block.get("by_severity"), _SEVERITY_ORDER),
            kind_counts=_ordered_counts(summary_block.get("by_kind"), _KIND_ORDER),
            top_rules=_top_items(summary_block.get("by_rule")),
            instances=_flatten_instances(payload.get("cms_data")),
            recent_findings=_preview_findings(regular_findings),
            summary_findings=_preview_findings(summary_findings),
            raw_json=json.dumps(payload, indent=2, ensure_ascii=False),
        )

    def log_excerpt(self, record: ScanRecord, *, stream: str, max_chars: int = 4000) -> str | None:
        raw_path = record.stdout_log_path if stream == "stdout" else record.stderr_log_path
        path = _optional_path(raw_path)
        if path is None or not path.exists():
            return None

        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return None

        cleaned = text.strip()
        if not cleaned:
            return None
        if len(cleaned) <= max_chars:
            return cleaned
        return cleaned[-max_chars:]


def _optional_path(raw_path: str | None) -> Path | None:
    if raw_path is None:
        return None
    text = str(raw_path).strip()
    return Path(text) if text else None


def _is_summary_finding(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    metadata = item.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    finding_id = str(item.get("id", "") or "").strip().lower()
    return metadata.get("is_summary") is True or finding_id.endswith("-summary")


def _build_summary_from_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    count_total = 0

    for item in findings:
        count_total += 1
        severity = str(item.get("severity", "info") or "info").lower()
        kind = str(item.get("kind", "info") or "info").lower()
        metadata = item.get("metadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        rule = str(metadata.get("rule") or item.get("id") or "<unknown>")

        by_severity[severity] = by_severity.get(severity, 0) + 1
        by_kind[kind] = by_kind.get(kind, 0) + 1
        by_rule[rule] = by_rule.get(rule, 0) + 1

    return {
        "count_total": count_total,
        "by_severity": by_severity,
        "by_kind": by_kind,
        "by_rule": by_rule,
    }


def _ordered_counts(raw_counts: Any, order: tuple[str, ...]) -> dict[str, int]:
    counts = raw_counts if isinstance(raw_counts, dict) else {}
    ordered: dict[str, int] = {}

    for key in order:
        try:
            ordered[key] = int(counts.get(key, 0) or 0)
        except Exception:
            ordered[key] = 0

    for key, value in counts.items():
        if key in ordered:
            continue
        try:
            ordered[str(key)] = int(value)
        except Exception:
            continue

    return ordered


def _top_items(raw_counts: Any, *, limit: int = 8) -> list[dict[str, Any]]:
    counts = raw_counts if isinstance(raw_counts, dict) else {}
    items: list[tuple[str, int]] = []

    for key, value in counts.items():
        try:
            count = int(value)
        except Exception:
            continue
        items.append((str(key), count))

    items.sort(key=lambda item: (-item[1], item[0]))
    return [{"key": key, "count": count} for key, count in items[:limit]]


def _flatten_instances(raw_cms_data: Any) -> list[dict[str, Any]]:
    cms_data = raw_cms_data if isinstance(raw_cms_data, dict) else {}
    items: list[dict[str, Any]] = []

    for cms_name, instances in cms_data.items():
        if not isinstance(instances, list):
            continue
        for instance in instances:
            if not isinstance(instance, dict):
                continue
            components_summary = instance.get("components_summary")
            components_summary = components_summary if isinstance(components_summary, dict) else {}
            items.append(
                {
                    "cms_name": str(instance.get("cms_name") or cms_name).title(),
                    "root_path": str(instance.get("root_path") or ""),
                    "version": str(instance.get("version") or "unknown"),
                    "component_count": int(components_summary.get("count_total", 0) or 0),
                    "count_core": int(components_summary.get("count_core", 0) or 0),
                    "count_additional": int(components_summary.get("count_additional", 0) or 0),
                    "count_unknown": int(components_summary.get("count_unknown", 0) or 0),
                }
            )

    items.sort(key=lambda item: (item["cms_name"], item["root_path"]))
    return items


def _preview_findings(items: list[dict[str, Any]], *, limit: int = 8) -> list[dict[str, Any]]:
    preview: list[dict[str, Any]] = []
    for item in items[:limit]:
        if not isinstance(item, dict):
            continue
        preview.append(
            {
                "id": str(item.get("id") or ""),
                "severity": str(item.get("severity") or "info"),
                "kind": str(item.get("kind") or "info"),
                "message": str(item.get("message") or ""),
                "instance_root": str(item.get("instance_root") or ""),
                "component_name": str(item.get("component_name") or ""),
            }
        )
    return preview


__all__ = ["ResultLoader"]
