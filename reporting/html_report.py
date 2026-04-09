from __future__ import annotations

from datetime import datetime
from html import escape
from pathlib import Path
from string import Template
from typing import Any, Iterable

from core.models import Result
from reporting.presenters import build_executive_summary, build_findings_view, build_instances_view

REPORT_TITLE = "CMS Security Scan Report"
_TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "report.html"


def render_html_report(result: Result) -> str:
    if not isinstance(result, Result):
        raise TypeError("render_html_report() expects a core.models.Result instance")

    executive = build_executive_summary(result)
    instances = build_instances_view(result)
    findings = build_findings_view(list(getattr(result, "findings", None) or []))
    generated_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

    template = Template(_load_template())
    return template.substitute(
        page_title=REPORT_TITLE,
        header_section=_render_header(result, executive, generated_at),
        executive_summary_section=_render_executive_summary(executive),
        instances_section=_render_instances(instances),
        findings_summary_section=_render_findings_summary(findings),
        summary_findings_section=_render_summary_findings(findings),
        regular_findings_section=_render_regular_findings(findings),
        recommendations_section=_render_recommendations(executive),
    )


def build_html_report(result: Result, output_path: str | Path) -> Path:
    output = Path(output_path).expanduser()
    if output.parent:
        output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_html_report(result), encoding="utf-8")
    return output


def html_report_path_for(json_output_path: str | Path) -> Path:
    return Path(json_output_path).expanduser().with_suffix(".html")


def _load_template() -> str:
    return _TEMPLATE_PATH.read_text(encoding="utf-8")


def _render_header(result: Result, executive: dict[str, Any], generated_at: str) -> str:
    status = str(getattr(result, "status", "unknown") or "unknown")
    details = [
        _meta_item("Host", str(getattr(result, "host", None) or "").strip() or "n/a"),
        _meta_item("Root", str(getattr(result, "root", None) or "").strip() or "n/a"),
        _meta_item("Status", _status_badge(status)),
        _meta_item("Generated", generated_at),
    ]

    return (
        '<header class="hero section">'
        '<div class="hero-copy">'
        '<p class="eyebrow">Static local report</p>'
        f"<h1>{escape(REPORT_TITLE)}</h1>"
        f'<p class="lead">{escape(executive["brief"])}</p>'
        f'<p class="muted">{escape(executive["conclusion"])}</p>'
        "</div>"
        f'<div class="hero-meta"><dl class="meta-grid">{"".join(details)}</dl></div>'
        "</header>"
    )


def _render_executive_summary(executive: dict[str, Any]) -> str:
    metrics = [
        _metric_card("Instances", str(executive["instance_count"])),
        _metric_card("Total findings", str(executive["finding_count_total"])),
        _metric_card("Actionable issues", str(executive["regular_finding_count"])),
        _metric_card("Summary findings", str(executive["summary_finding_count"])),
    ]

    severity_badges = "".join(
        _count_badge(item["label"], item["count"], css_class=f"severity severity-{item['key']}")
        for item in executive["severity_items"]
    )
    kind_badges = "".join(
        _count_badge(item["label"], item["count"], css_class="kind-badge")
        for item in executive["kind_items"]
    ) or '<span class="muted">No kind-specific findings</span>'

    highest = executive["highest_severity"]
    return (
        '<section class="section">'
        '<div class="section-heading">'
        "<h2>Executive summary</h2>"
        f'<span class="pill pill-outline">Highest severity: {escape(highest.title())}</span>'
        "</div>"
        f'<div class="metric-grid">{"".join(metrics)}</div>'
        '<div class="split-grid">'
        '<article class="card">'
        "<h3>By severity</h3>"
        f'<div class="badge-row">{severity_badges}</div>'
        "</article>"
        '<article class="card">'
        "<h3>By kind</h3>"
        f'<div class="badge-row">{kind_badges}</div>'
        "</article>"
        "</div>"
        "</section>"
    )


def _render_instances(instances: dict[str, Any]) -> str:
    items = instances.get("items", [])
    if not items:
        body = '<div class="empty-state">No CMS instances are present in this scan result.</div>'
    else:
        body = "".join(_render_instance_card(item) for item in items)

    return (
        '<section class="section">'
        '<div class="section-heading">'
        "<h2>CMS instances</h2>"
        f'<span class="pill">{int(instances.get("total_instances", 0))} total</span>'
        "</div>"
        f'<div class="stack">{body}</div>'
        "</section>"
    )


def _render_instance_card(item: dict[str, Any]) -> str:
    classification_badges = "".join(
        _count_badge(entry["label"], entry["count"], css_class="pill pill-soft")
        for entry in item["classification_counts"]
    ) or '<span class="muted">No classification data</span>'

    type_badges = "".join(
        _count_badge(entry["label"], entry["count"], css_class="pill pill-soft")
        for entry in item["component_type_counts"][:8]
    )
    if len(item["component_type_counts"]) > 8:
        type_badges += f'<span class="muted">+{len(item["component_type_counts"]) - 8} more types</span>'
    if not type_badges:
        type_badges = '<span class="muted">No component types</span>'

    preview_table = _render_components_table(item["components_preview"])
    overflow = ""
    if item["has_component_overflow"]:
        overflow = (
            '<details class="details-block">'
            f'<summary>Show all {item["component_count"]} components</summary>'
            f'{_render_components_table(item["components_all"])}'
            "</details>"
        )

    return (
        '<article class="card instance-card">'
        '<div class="card-header">'
        f'<div><h3>{escape(item["cms_name"].title())}</h3><p class="muted">{escape(item["root_path"])}</p></div>'
        f'<div class="badge-row">{_count_badge("Issues", item["regular_findings_count"], "pill")}{_count_badge("Summaries", item["summary_findings_count"], "pill pill-outline")}</div>'
        "</div>"
        '<dl class="key-grid">'
        f'{_kv_row("Root path", item["root_path"])}'
        f'{_kv_row("Core version", item.get("version") or "unknown")}'
        f'{_kv_row("WWW root", item.get("wwwroot") or "n/a")}'
        f'{_kv_row("Components", str(item["component_count"]))}'
        "</dl>"
        '<div class="subsection">'
        "<h4>Component classifications</h4>"
        f'<div class="badge-row">{classification_badges}</div>'
        "</div>"
        '<div class="subsection">'
        "<h4>Component types</h4>"
        f'<div class="badge-row">{type_badges}</div>'
        "</div>"
        '<div class="subsection">'
        f"<h4>Components preview</h4>{preview_table}{overflow}"
        "</div>"
        "</article>"
    )


def _render_components_table(components: list[dict[str, str]]) -> str:
    if not components:
        return '<div class="empty-inline">No components recorded.</div>'

    rows = []
    for component in components:
        rows.append(
            "<tr>"
            f"<td><code>{escape(component['name'])}</code></td>"
            f"<td>{escape(component['type'])}</td>"
            f"<td>{escape(component['version'])}</td>"
            f"<td>{escape(component['classification'])}</td>"
            f"<td><code>{escape(component['path'])}</code></td>"
            "</tr>"
        )

    return (
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr><th>Name</th><th>Type</th><th>Version</th><th>Classification</th><th>Path</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )


def _render_findings_summary(findings: dict[str, Any]) -> str:
    aggregates = findings["aggregates"]
    cards = [
        _render_count_card("By severity", aggregates["by_severity"], code_labels=False),
        _render_count_card("By kind", aggregates["by_kind"], code_labels=False),
        _render_count_card("By rule", aggregates["by_rule"]),
        _render_count_card("By component type", aggregates["by_component_type"]),
        _render_count_card("By instance", aggregates["by_instance"]),
    ]
    return (
        '<section class="section">'
        '<div class="section-heading"><h2>Findings summary</h2></div>'
        f'<div class="summary-grid">{"".join(cards)}</div>'
        "</section>"
    )


def _render_summary_findings(findings: dict[str, Any]) -> str:
    items = findings["summary_findings"]
    body = (
        "".join(_render_finding_card(item) for item in items)
        if items
        else '<div class="empty-state">No summary findings were produced.</div>'
    )
    return (
        '<section class="section">'
        '<div class="section-heading">'
        "<h2>Summary findings</h2>"
        f'<span class="pill">{findings["summary_count"]} total</span>'
        "</div>"
        f'<div class="stack">{body}</div>'
        "</section>"
    )


def _render_regular_findings(findings: dict[str, Any]) -> str:
    groups = findings["regular_groups"]
    if not groups:
        body = '<div class="empty-state">No regular findings were reported.</div>'
    else:
        rendered_groups = []
        for group in groups:
            rendered_groups.append(
                '<section class="severity-group">'
                '<div class="section-heading">'
                f'<h3>{escape(group["severity_label"])}</h3>'
                f'<span class="severity severity-{escape(group["severity"])}">{group["count"]}</span>'
                "</div>"
                f'<div class="stack">{"".join(_render_finding_card(item) for item in group["items"])}</div>'
                "</section>"
            )
        body = "".join(rendered_groups)

    return (
        '<section class="section">'
        '<div class="section-heading">'
        "<h2>Regular findings by severity</h2>"
        f'<span class="pill">{findings["regular_count"]} total</span>'
        "</div>"
        f"{body}"
        "</section>"
    )


def _render_finding_card(item: dict[str, Any]) -> str:
    component_line = ""
    if item["component_name"]:
        component_line = f'<span class="scope-pill">Component: <code>{escape(item["component_name"])}</code></span>'

    metadata_block = _render_highlight_block("Metadata summary", item["metadata_highlights"])
    evidence_block = _render_highlight_block("Evidence summary", item["evidence_highlights"])
    details = _render_json_details("Metadata JSON", item["metadata_json"]) + _render_json_details(
        "Evidence JSON",
        item["evidence_json"],
    )

    return (
        f'<article class="card finding-card finding-{escape(item["severity"])}">'
        '<div class="card-header finding-header">'
        f'<div class="badge-row"><span class="severity severity-{escape(item["severity"])}">{escape(item["severity_label"])}</span><span class="kind-badge">{escape(item["kind_label"])}</span></div>'
        f'<code class="finding-id">{escape(item["id"])}</code>'
        "</div>"
        f'<h4 class="finding-message">{escape(item["message"])}</h4>'
        '<div class="scope-row">'
        f'<span class="scope-pill">Instance: <code>{escape(item["instance_root"])}</code></span>'
        f"{component_line}"
        "</div>"
        '<div class="split-grid">'
        f"{metadata_block}"
        f"{evidence_block}"
        "</div>"
        f"{details}"
        "</article>"
    )


def _render_highlight_block(title: str, items: list[dict[str, str]]) -> str:
    if not items:
        return (
            '<article class="card card-subtle">'
            f"<h5>{escape(title)}</h5>"
            '<p class="muted">No concise fields available.</p>'
            "</article>"
        )

    rows = []
    for item in items:
        rows.append(
            '<div class="mini-kv">'
            f"<dt>{escape(item['label'])}</dt>"
            f"<dd>{escape(item['value'])}</dd>"
            "</div>"
        )

    return (
        '<article class="card card-subtle">'
        f"<h5>{escape(title)}</h5>"
        f'<dl class="mini-grid">{"".join(rows)}</dl>'
        "</article>"
    )


def _render_json_details(title: str, payload: str) -> str:
    if not payload:
        return ""
    return (
        '<details class="details-block">'
        f"<summary>{escape(title)}</summary>"
        f"<pre>{escape(payload)}</pre>"
        "</details>"
    )


def _render_recommendations(executive: dict[str, Any]) -> str:
    items = "".join(f"<li>{escape(item)}</li>" for item in executive["recommendations"])
    return (
        '<section class="section">'
        '<div class="section-heading"><h2>Recommended next actions</h2></div>'
        '<article class="card">'
        f'<ul class="recommendations">{items}</ul>'
        "</article>"
        "</section>"
    )


def _render_count_card(title: str, items: Iterable[dict[str, Any]], *, code_labels: bool = True) -> str:
    entries = list(items)
    if not entries:
        body = '<p class="muted">No data</p>'
    else:
        lines = []
        for item in entries:
            label = escape(str(item["display"]))
            if code_labels:
                label = f"<code>{label}</code>"
            lines.append(
                '<li class="count-row">'
                f"<span>{label}</span>"
                f'<strong>{int(item["count"])}</strong>'
                "</li>"
            )
        body = f'<ul class="count-list">{"".join(lines)}</ul>'

    return f'<article class="card"><h3>{escape(title)}</h3>{body}</article>'


def _metric_card(label: str, value: str) -> str:
    return (
        '<article class="metric-card">'
        f"<span>{escape(label)}</span>"
        f"<strong>{escape(value)}</strong>"
        "</article>"
    )


def _count_badge(label: str, count: int, css_class: str) -> str:
    return f'<span class="{escape(css_class)}">{escape(label)}: {int(count)}</span>'


def _meta_item(label: str, value: str) -> str:
    return f"<div><dt>{escape(label)}</dt><dd>{value}</dd></div>"


def _kv_row(label: str, value: str) -> str:
    return f"<div><dt>{escape(label)}</dt><dd><code>{escape(value)}</code></dd></div>"


def _status_badge(status: str) -> str:
    normalized = status.strip().lower()
    css_class = "status-ok"
    if normalized in {"error", "failed"}:
        css_class = "status-error"
    elif normalized in {"skipped", "warning"}:
        css_class = "status-warning"
    return f'<span class="pill {css_class}">{escape(status.upper())}</span>'


__all__ = ["build_html_report", "html_report_path_for", "render_html_report"]
