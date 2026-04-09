from __future__ import annotations

from typing import Any

from core.models import Result
from reporting.json_report import build_findings_summary

from .findings import KIND_ORDER, SEVERITY_ORDER, is_summary_finding


def build_executive_summary(result: Result) -> dict[str, Any]:
    findings = list(getattr(result, "findings", None) or [])
    regular_summary = build_findings_summary(findings)
    summary_finding_count = sum(1 for finding in findings if is_summary_finding(finding))
    instance_count = sum(len(instances or []) for instances in (getattr(result, "cms_data", None) or {}).values())

    cms_counts: dict[str, int] = {}
    for cms_name, instances in (getattr(result, "cms_data", None) or {}).items():
        cms_counts[str(cms_name)] = len(instances or [])

    severity_counts = {
        severity: int(regular_summary.get("by_severity", {}).get(severity, 0) or 0)
        for severity in SEVERITY_ORDER
    }
    kind_counts = {
        str(key): int(value)
        for key, value in (regular_summary.get("by_kind", {}) or {}).items()
    }

    return {
        "instance_count": instance_count,
        "cms_counts": cms_counts,
        "finding_count_total": len(findings),
        "regular_finding_count": int(regular_summary.get("count_total", 0) or 0),
        "summary_finding_count": summary_finding_count,
        "severity_items": [
            {"key": severity, "label": severity.title(), "count": severity_counts[severity]}
            for severity in SEVERITY_ORDER
        ],
        "kind_items": _ordered_kind_items(kind_counts),
        "highest_severity": _highest_severity(severity_counts),
        "brief": _brief_text(instance_count, cms_counts, regular_summary),
        "conclusion": _conclusion_text(instance_count, regular_summary),
        "recommendations": _build_recommendations(instance_count, severity_counts, kind_counts),
    }


def _ordered_kind_items(counts: dict[str, int]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()

    for key in KIND_ORDER:
        if counts.get(key, 0) <= 0:
            continue
        items.append({"key": key, "label": _kind_label(key), "count": counts[key]})
        seen.add(key)

    for key in sorted(key for key in counts if key not in seen):
        items.append({"key": key, "label": _kind_label(key), "count": counts[key]})

    return items


def _highest_severity(counts: dict[str, int]) -> str:
    for severity in SEVERITY_ORDER:
        if counts.get(severity, 0) > 0:
            return severity
    return "info"


def _brief_text(instance_count: int, cms_counts: dict[str, int], regular_summary: dict[str, Any]) -> str:
    cms_fragment = _cms_fragment(instance_count, cms_counts)
    total = int(regular_summary.get("count_total", 0) or 0)
    if total <= 0:
        return f"{cms_fragment}. No actionable findings were reported."

    by_severity = regular_summary.get("by_severity", {}) or {}
    high = int(by_severity.get("high", 0) or 0)
    critical = int(by_severity.get("critical", 0) or 0)
    medium = int(by_severity.get("medium", 0) or 0)

    severity_parts: list[str] = []
    if critical:
        severity_parts.append(f"{critical} critical")
    if high:
        severity_parts.append(f"{high} high")
    if medium:
        severity_parts.append(f"{medium} medium")

    if severity_parts:
        return f"{cms_fragment}. Found {total} actionable findings, including {', '.join(severity_parts)}."
    return f"{cms_fragment}. Found {total} actionable findings."


def _conclusion_text(instance_count: int, regular_summary: dict[str, Any]) -> str:
    total = int(regular_summary.get("count_total", 0) or 0)
    by_kind = regular_summary.get("by_kind", {}) or {}

    if instance_count <= 0:
        return "No supported CMS instances were detected in the scan result."
    if total <= 0:
        return "No regular findings were reported for the detected CMS instances."
    if int(by_kind.get("vuln", 0) or 0) > 0:
        return "The main risk comes from vulnerability findings and should be prioritized for remediation."
    if int(by_kind.get("web_exposure", 0) or 0) > 0:
        return "Sensitive files appear to be reachable over the web and should be locked down first."
    if int(by_kind.get("misconfig", 0) or 0) > 0:
        return "Misconfiguration findings indicate configuration hardening is still needed."
    return "The scan found actionable issues that warrant manual review and follow-up remediation."


def _build_recommendations(
    instance_count: int,
    severity_counts: dict[str, int],
    kind_counts: dict[str, int],
) -> list[str]:
    recommendations: list[str] = []

    if instance_count <= 0:
        return ["Verify the scan target path and rerun discovery to confirm CMS instances are present."]

    if severity_counts.get("critical", 0) or severity_counts.get("high", 0):
        recommendations.append("Review critical and high severity findings first and validate the exposure manually.")
    if kind_counts.get("vuln", 0):
        recommendations.append("Update vulnerable CMS core/components to fixed releases and review the referenced advisories.")
    if kind_counts.get("misconfig", 0):
        recommendations.append("Tighten permissions on sensitive files and remove unsafe group/world access.")
    if kind_counts.get("suspicious", 0):
        recommendations.append("Remove backup artifacts, dumps, archives, and secret files from production paths.")
    if kind_counts.get("web_exposure", 0):
        recommendations.append("Block direct web access to sensitive files and verify web server rules for those paths.")
    if kind_counts.get("error", 0):
        recommendations.append("Investigate analyzer errors, fix access/runtime issues, and rerun the scan.")
    if not recommendations:
        recommendations.append("Keep patch levels under review and rerun the scan after infrastructure or code changes.")

    return recommendations


def _cms_fragment(instance_count: int, cms_counts: dict[str, int]) -> str:
    if instance_count <= 0:
        return "No CMS instances detected"

    non_zero = [(cms_name, count) for cms_name, count in sorted(cms_counts.items()) if count > 0]
    if not non_zero:
        noun = "instance" if instance_count == 1 else "instances"
        return f"Detected {instance_count} CMS {noun}"
    if len(non_zero) == 1:
        cms_name, count = non_zero[0]
        noun = "instance" if count == 1 else "instances"
        return f"Detected {count} {cms_name.title()} {noun}"

    parts = [f"{count} {cms_name.title()}" for cms_name, count in non_zero]
    return f"Detected {instance_count} CMS instances ({', '.join(parts)})"


def _kind_label(value: str) -> str:
    if value == "web_exposure":
        return "Web exposure"
    return value.replace("_", " ").title()


__all__ = ["build_executive_summary"]
