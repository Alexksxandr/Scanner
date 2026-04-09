from __future__ import annotations

import json
from collections import Counter
from typing import Any, Mapping

from core.models import Finding, json_safe
from reporting.json_report import build_findings_summary

SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
KIND_ORDER: tuple[str, ...] = (
    "vuln",
    "misconfig",
    "suspicious",
    "web_exposure",
    "error",
    "outdated",
    "info",
)

_REGULAR_METADATA_KEYS: tuple[str, ...] = (
    "advisory_id",
    "installed_version",
    "matched_ranges",
    "relative_path",
    "file_kind",
    "rule",
    "status_code",
    "url",
    "mode_octal",
    "component_type",
    "component_classification",
    "component_path",
    "confidence",
    "match_type",
    "exposure_mode",
    "scope",
    "source",
    "advisory_source",
)
_SUMMARY_METADATA_KEYS: tuple[str, ...] = (
    "count_total",
    "count_unique_cves",
    "by_severity",
    "by_kind",
    "by_rule",
    "by_file_kind",
    "top_directories",
    "by_source",
    "by_scope",
    "by_exposure_mode",
    "by_php_file_type",
    "installed_version",
    "advisory_source",
    "examples",
)
_EVIDENCE_KEYS: tuple[str, ...] = ("path", "matched_bytes", "summary", "references")

_HIGHLIGHT_LABELS: dict[str, str] = {
    "advisory_id": "Advisory",
    "advisory_source": "Source",
    "by_exposure_mode": "Exposure modes",
    "by_file_kind": "File kinds",
    "by_kind": "Kinds",
    "by_php_file_type": "PHP file types",
    "by_rule": "Rules",
    "by_scope": "Scopes",
    "by_severity": "Severity split",
    "by_source": "Sources",
    "component_classification": "Classification",
    "component_path": "Component path",
    "component_type": "Component type",
    "confidence": "Confidence",
    "count_total": "Total",
    "count_unique_cves": "Unique CVEs",
    "examples": "Examples",
    "exposure_mode": "Exposure mode",
    "file_kind": "File kind",
    "installed_version": "Installed version",
    "match_type": "Match type",
    "matched_bytes": "Matched bytes",
    "matched_ranges": "Matched ranges",
    "mode_octal": "Mode",
    "path": "Path",
    "references": "References",
    "relative_path": "Relative path",
    "rule": "Rule",
    "scope": "Scope",
    "source": "Source",
    "status_code": "HTTP status",
    "summary": "Summary",
    "top_directories": "Top directories",
    "url": "URL",
}


def is_summary_finding(finding: Finding) -> bool:
    metadata = _mapping(getattr(finding, "metadata", None))
    finding_id = str(getattr(finding, "id", "") or "").strip().lower()
    return metadata.get("is_summary") is True or finding_id.endswith("-summary")


def build_findings_view(findings: list[Finding] | None) -> dict[str, Any]:
    items = list(findings or [])
    regular_findings = [finding for finding in items if not is_summary_finding(finding)]
    summary_findings = [finding for finding in items if is_summary_finding(finding)]
    summary = build_findings_summary(items)

    by_component_type: Counter[str] = Counter()
    for finding in regular_findings:
        by_component_type[_component_type_bucket(finding)] += 1

    regular_groups = []
    for severity in SEVERITY_ORDER:
        group_items = [
            _finding_to_view_model(finding, summary_finding=False)
            for finding in _sort_findings(regular_findings, severity=severity)
        ]
        if group_items:
            regular_groups.append(
                {
                    "severity": severity,
                    "severity_label": _humanize_token(severity),
                    "count": len(group_items),
                    "items": group_items,
                }
            )

    summary_items = [
        _finding_to_view_model(finding, summary_finding=True)
        for finding in _sort_findings(summary_findings)
    ]

    return {
        "regular_count": len(regular_findings),
        "summary_count": len(summary_findings),
        "summary_findings": summary_items,
        "regular_groups": regular_groups,
        "aggregates": {
            "by_severity": _severity_items(summary.get("by_severity", {})),
            "by_kind": _ordered_count_items(summary.get("by_kind", {}), KIND_ORDER),
            "by_rule": _count_items(summary.get("by_rule", {})),
            "by_component_type": _count_items(dict(by_component_type)),
            "by_instance": _count_items(summary.get("by_instance", {})),
        },
    }


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _sort_findings(findings: list[Finding], *, severity: str | None = None) -> list[Finding]:
    candidates = findings
    if severity is not None:
        candidates = [finding for finding in findings if getattr(finding, "severity", "") == severity]

    severity_rank = {name: index for index, name in enumerate(SEVERITY_ORDER)}
    return sorted(
        candidates,
        key=lambda finding: (
            severity_rank.get(str(getattr(finding, "severity", "") or ""), len(SEVERITY_ORDER)),
            str(getattr(finding, "instance_root", "") or ""),
            str(getattr(finding, "kind", "") or ""),
            str(getattr(finding, "id", "") or ""),
        ),
    )


def _finding_to_view_model(finding: Finding, *, summary_finding: bool) -> dict[str, Any]:
    metadata = _mapping(getattr(finding, "metadata", None))
    evidence = _mapping(getattr(finding, "evidence", None))
    component_name = str(
        getattr(finding, "component_name", None) or metadata.get("component_name") or ""
    ).strip()

    return {
        "id": str(getattr(finding, "id", "") or ""),
        "kind": str(getattr(finding, "kind", "info") or "info"),
        "kind_label": _humanize_token(getattr(finding, "kind", "info")),
        "severity": str(getattr(finding, "severity", "info") or "info"),
        "severity_label": _humanize_token(getattr(finding, "severity", "info")),
        "message": str(getattr(finding, "message", "") or ""),
        "instance_root": str(getattr(finding, "instance_root", "") or "").strip() or "<unknown>",
        "component_name": component_name or None,
        "metadata_highlights": _build_highlights(
            metadata,
            preferred_keys=_SUMMARY_METADATA_KEYS if summary_finding else _REGULAR_METADATA_KEYS,
        ),
        "evidence_highlights": _build_highlights(evidence, preferred_keys=_EVIDENCE_KEYS),
        "metadata_json": _json_block(metadata),
        "evidence_json": _json_block(evidence),
    }


def _build_highlights(
    payload: Mapping[str, Any],
    *,
    preferred_keys: tuple[str, ...],
    max_items: int = 6,
) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    seen: set[str] = set()

    for key in preferred_keys:
        if key not in payload:
            continue
        rendered = _format_highlight_value(key, payload.get(key))
        if rendered is None:
            continue
        items.append({"label": _label_for_key(key), "value": rendered})
        seen.add(key)
        if len(items) >= max_items:
            return items

    for key in sorted(payload):
        if key in seen:
            continue
        value = payload.get(key)
        if isinstance(value, (dict, list, tuple, set)):
            continue
        rendered = _format_highlight_value(key, value)
        if rendered is None:
            continue
        items.append({"label": _label_for_key(key), "value": rendered})
        if len(items) >= max_items:
            break

    return items


def _format_highlight_value(key: str, value: Any) -> str | None:
    if value is None:
        return None

    if key == "matched_ranges":
        rendered = _format_matched_ranges(value)
        return rendered or None

    if key == "references" and isinstance(value, list):
        return f"{len(value)} reference(s)"

    if key == "examples" and isinstance(value, list):
        return f"{len(value)} example(s)"

    if key.startswith("by_") or key == "top_directories":
        if isinstance(value, Mapping):
            return _format_counter_mapping(value)

    if key == "summary":
        return _truncate(str(value), 240)

    if isinstance(value, Mapping):
        return _truncate(json.dumps(json_safe(value), ensure_ascii=False, sort_keys=True), 240)

    if isinstance(value, (list, tuple, set)):
        simple_values = [str(item) for item in value]
        if not simple_values:
            return None
        return _truncate(", ".join(simple_values), 240)

    text = str(value).strip()
    return text or None


def _format_matched_ranges(value: Any) -> str:
    if not isinstance(value, list):
        return str(value)

    ranges: list[str] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        constraints = item.get("constraints")
        if not isinstance(constraints, list):
            continue
        parts: list[str] = []
        for constraint in constraints:
            if not isinstance(constraint, dict):
                continue
            operator = str(constraint.get("operator", "") or "").strip()
            version = str(constraint.get("version", "") or "").strip()
            if operator or version:
                parts.append(f"{operator} {version}".strip())
        if parts:
            ranges.append(", ".join(parts))
    return "; ".join(ranges)


def _format_counter_mapping(value: Mapping[str, Any]) -> str:
    items = []
    for key, raw_count in value.items():
        try:
            count = int(raw_count)
        except Exception:
            continue
        items.append((str(key), count))

    items.sort(key=lambda item: (-item[1], item[0]))
    return ", ".join(f"{name} ({count})" for name, count in items)


def _truncate(text: str, limit: int) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 1].rstrip()}…"


def _json_block(payload: Mapping[str, Any]) -> str:
    if not payload:
        return ""
    return json.dumps(json_safe(payload), indent=2, ensure_ascii=False, sort_keys=True)


def _component_type_bucket(finding: Finding) -> str:
    metadata = _mapping(getattr(finding, "metadata", None))
    component_type = str(metadata.get("component_type", "") or "").strip()
    if component_type:
        return component_type

    component_name = str(
        getattr(finding, "component_name", None) or metadata.get("component_name") or ""
    ).strip()
    if component_name.lower() == "core":
        return "core"
    if component_name:
        return "component"
    return "<unknown>"


def _severity_items(counts: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "key": severity,
            "display": _humanize_token(severity),
            "count": int(counts.get(severity, 0) or 0),
        }
        for severity in SEVERITY_ORDER
    ]


def _ordered_count_items(counts: Mapping[str, Any], order: tuple[str, ...]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()

    for key in order:
        raw = counts.get(key)
        if not raw:
            continue
        items.append({"key": key, "display": _humanize_token(key), "count": int(raw)})
        seen.add(key)

    remaining = []
    for key, raw in counts.items():
        if key in seen:
            continue
        try:
            count = int(raw)
        except Exception:
            continue
        remaining.append((str(key), count))

    remaining.sort(key=lambda item: (-item[1], item[0]))
    items.extend({"key": key, "display": _humanize_token(key), "count": count} for key, count in remaining)
    return items


def _count_items(counts: Mapping[str, Any]) -> list[dict[str, Any]]:
    items = []
    for key, raw in counts.items():
        try:
            count = int(raw)
        except Exception:
            continue
        items.append((str(key), count))

    items.sort(key=lambda item: (-item[1], item[0]))
    return [{"key": key, "display": key, "count": count} for key, count in items]


def _label_for_key(key: str) -> str:
    return _HIGHLIGHT_LABELS.get(key, _humanize_token(key))


def _humanize_token(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return "Unknown"
    if text == "<unknown>":
        return "Unknown"
    if text.isupper() and "_" not in text:
        return text
    return text.replace("_", " ").replace("-", " ").strip().title()


__all__ = ["SEVERITY_ORDER", "KIND_ORDER", "build_findings_view", "is_summary_finding"]
