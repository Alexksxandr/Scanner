from __future__ import annotations

"""Moodle core advisory DB adapter for the bundled NVD-like vulnerability feed."""

import json
from pathlib import Path
from typing import Any, Iterable

from core.vuln_contract import (
    AffectedVersionRange,
    VersionConstraint,
    VersionOperator,
    VulnerabilityRecord,
    core_product_ref,
)
from storage.versions import compare_versions, normalize_version

BUNDLED_CORE_ADVISORY_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "moodle" / "moodle_vulns.json"


def _constraint(operator: VersionOperator, version: str) -> VersionConstraint:
    """Builds a normalized version constraint."""

    return VersionConstraint(
        operator=operator,
        version=normalize_version(version).canonical,
    )


def _load_json_file(path: str | Path) -> Any:
    """Reads a JSON file and returns the parsed payload."""

    path_obj = Path(path)
    return json.loads(path_obj.read_text(encoding="utf-8"))


def _iter_payload_entries(payload: Any) -> Iterable[dict[str, Any]]:
    """Yields raw CVE wrapper entries from the expected NVD-like top-level payload."""

    if not isinstance(payload, dict):
        raise TypeError("Top-level advisory DB payload must be a dict with a 'vulnerabilities' list")

    entries = payload.get("vulnerabilities")
    if not isinstance(entries, list):
        raise TypeError("Top-level advisory DB payload must contain a 'vulnerabilities' list")

    for entry in entries:
        if not isinstance(entry, dict):
            raise TypeError("Top-level advisory DB entries must be dict objects")
        yield entry


def _unwrap_cve(entry: dict[str, Any]) -> dict[str, Any]:
    """Returns the inner CVE object from one raw vulnerability entry."""

    cve = entry.get("cve")
    if not isinstance(cve, dict):
        raise TypeError("Advisory entry must contain a dict-like 'cve' object")
    return cve


def _parse_cpe23(criteria: str) -> tuple[str, str, str, str] | None:
    """Extracts part/vendor/product/version from a CPE 2.3 string."""

    text = str(criteria or "").strip()
    parts = text.split(":")
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    return (
        parts[2].strip().lower(),
        parts[3].strip().lower(),
        parts[4].strip().lower(),
        parts[5].strip(),
    )


def _is_moodle_core_match(cpe_match: dict[str, Any]) -> bool:
    """Returns True when the raw CPE match targets Moodle core and is marked vulnerable."""

    if cpe_match.get("vulnerable") is not True:
        return False

    parsed = _parse_cpe23(str(cpe_match.get("criteria") or ""))
    if parsed is None:
        return False

    part, vendor, product, _version = parsed
    return part == "a" and vendor == "moodle" and product == "moodle"


def affected_range_from_cpe_match(cpe_match: dict[str, Any]) -> AffectedVersionRange | None:
    """Builds an affected version range from one Moodle core CPE match entry."""

    if not isinstance(cpe_match, dict):
        raise TypeError("CPE match entry must be a dict")

    if not _is_moodle_core_match(cpe_match):
        return None

    parsed = _parse_cpe23(str(cpe_match.get("criteria") or ""))
    if parsed is None:
        raise ValueError(f"Unsupported CPE criteria: {cpe_match.get('criteria')!r}")

    _part, _vendor, _product, version = parsed

    constraints: list[VersionConstraint] = []
    lower_version: str | None = None
    upper_version: str | None = None

    start_including = cpe_match.get("versionStartIncluding")
    if start_including is not None:
        lower_version = str(start_including)
        constraints.append(_constraint(">=", lower_version))

    start_excluding = cpe_match.get("versionStartExcluding")
    if start_excluding is not None:
        lower_version = str(start_excluding)
        constraints.append(_constraint(">", lower_version))

    end_including = cpe_match.get("versionEndIncluding")
    if end_including is not None:
        upper_version = str(end_including)
        constraints.append(_constraint("<=", upper_version))

    end_excluding = cpe_match.get("versionEndExcluding")
    if end_excluding is not None:
        upper_version = str(end_excluding)
        constraints.append(_constraint("<", upper_version))

    if lower_version is not None and upper_version is not None and compare_versions(lower_version, upper_version) > 0:
        raise ValueError(f"Reversed CPE version range is not allowed: {cpe_match!r}")

    if constraints:
        return AffectedVersionRange(constraints=tuple(constraints))

    if version and version not in {"*", "-"}:
        return AffectedVersionRange(constraints=(_constraint("==", version),))

    return None


def _normalized_operator(value: Any) -> str:
    return str(value or "").strip().upper()


def _collect_ranges_from_node(node: dict[str, Any]) -> tuple[AffectedVersionRange, ...]:
    """Collects ranges from one node.

    The current vuln contract cannot express cross-product conjunctions from NVD-style
    `AND` branches, so explicit `AND` nodes are skipped conservatively instead of being
    flattened into Moodle-only ranges.
    """

    if not isinstance(node, dict):
        return ()

    if node.get("negate") is True:
        return ()

    operator = _normalized_operator(node.get("operator"))
    if operator == "AND":
        return ()

    ranges: list[AffectedVersionRange] = []

    matches = node.get("cpeMatch")
    if isinstance(matches, list):
        for match in matches:
            if isinstance(match, dict):
                affected_range = affected_range_from_cpe_match(match)
                if affected_range is not None:
                    ranges.append(affected_range)

    nested_nodes = node.get("nodes")
    if isinstance(nested_nodes, list):
        for nested_node in nested_nodes:
            if isinstance(nested_node, dict):
                ranges.extend(_collect_ranges_from_node(nested_node))

    children = node.get("children")
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict):
                ranges.extend(_collect_ranges_from_node(child))

    return tuple(ranges)


def _collect_ranges_from_configuration(configuration: dict[str, Any]) -> tuple[AffectedVersionRange, ...]:
    """Collects Moodle core ranges from one configuration.

    Explicit top-level `AND` configurations are skipped conservatively because they may
    encode conjunctions with other products that cannot be represented by a single
    `VulnerabilityRecord(product=core_product_ref("moodle"), affected_ranges=...)`.
    """

    if not isinstance(configuration, dict):
        return ()

    nodes = configuration.get("nodes")
    if not isinstance(nodes, list):
        return ()

    operator = _normalized_operator(configuration.get("operator"))
    if operator == "AND":
        return ()

    ranges: list[AffectedVersionRange] = []
    for node in nodes:
        if isinstance(node, dict):
            ranges.extend(_collect_ranges_from_node(node))

    return tuple(ranges)


def _extract_summary(cve: dict[str, Any]) -> str | None:
    """Returns the English description when available, otherwise the first non-empty one."""

    descriptions = cve.get("descriptions")
    if not isinstance(descriptions, list):
        return None

    fallback: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            continue

        value = str(item.get("value") or "").strip()
        if not value:
            continue

        if fallback is None:
            fallback = value
        if str(item.get("lang") or "").strip().lower() == "en":
            return value

    return fallback


def _extract_base_metadata(cve: dict[str, Any]) -> dict[str, Any]:
    """Extracts source-level metadata that is useful across reporting and triage."""

    metadata: dict[str, Any] = {}

    published = str(cve.get("published") or "").strip()
    if published:
        metadata["published_at"] = published

    last_modified = str(cve.get("lastModified") or "").strip()
    if last_modified:
        metadata["last_modified_at"] = last_modified

    vuln_status = str(cve.get("vulnStatus") or "").strip()
    if vuln_status:
        metadata["vuln_status"] = vuln_status

    source_identifier = str(cve.get("sourceIdentifier") or "").strip()
    if source_identifier:
        metadata["source_identifier"] = source_identifier

    return metadata


def _extract_preferred_cvss(cve: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
    """Returns normalized CVSS metadata using preference order v3.1 -> v3.0 -> v2."""

    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return None, {}

    metric_specs = (
        ("cvssMetricV31", "cvssData", "baseSeverity"),
        ("cvssMetricV30", "cvssData", "baseSeverity"),
        ("cvssMetricV2", "metric", "baseSeverity"),
    )

    for metric_key, severity_source, severity_key in metric_specs:
        metric_list = metrics.get(metric_key)
        if not isinstance(metric_list, list):
            continue

        for item in metric_list:
            if not isinstance(item, dict):
                continue

            cvss_data = item.get("cvssData")
            if not isinstance(cvss_data, dict):
                continue

            if severity_source == "cvssData":
                severity = cvss_data.get(severity_key)
            else:
                severity = item.get(severity_key)

            metadata: dict[str, Any] = {}
            if cvss_data.get("baseScore") is not None:
                metadata["cvss"] = cvss_data.get("baseScore")
            if cvss_data.get("version") is not None:
                metadata["cvss_version"] = cvss_data.get("version")
            if cvss_data.get("vectorString") is not None:
                metadata["cvss_vector"] = cvss_data.get("vectorString")
            source = str(item.get("source") or "").strip()
            if source:
                metadata["cvss_source"] = source
            metric_type = str(item.get("type") or "").strip()
            if metric_type:
                metadata["cvss_type"] = metric_type
            metadata["cvss_metric_family"] = metric_key

            return severity, metadata

    return None, {}


def _extract_references(cve: dict[str, Any]) -> tuple[str, ...]:
    """Extracts reference URLs while preserving source order."""

    references = cve.get("references")
    if not isinstance(references, list):
        return ()

    urls: list[str] = []
    for item in references:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        if url:
            urls.append(url)
    return tuple(urls)


def _extract_affected_ranges(cve: dict[str, Any]) -> tuple[AffectedVersionRange, ...]:
    """Collects all Moodle core affected ranges from NVD-like configuration nodes."""

    configurations = cve.get("configurations")
    if not isinstance(configurations, list):
        return ()

    ranges: list[AffectedVersionRange] = []
    seen: set[tuple[tuple[str, str], ...]] = set()

    for configuration in configurations:
        for affected_range in _collect_ranges_from_configuration(configuration):
            key = tuple((constraint.operator, constraint.version) for constraint in affected_range.constraints)
            if key in seen:
                continue
            seen.add(key)
            ranges.append(affected_range)

    return tuple(ranges)


def advisory_record_from_entry(
    entry: dict[str, Any],
    *,
    source: str,
) -> VulnerabilityRecord | None:
    """Converts one raw NVD-like CVE entry into a normalized internal advisory record."""

    if not isinstance(entry, dict):
        raise TypeError("Advisory entry must be a dict")

    cve = _unwrap_cve(entry)
    affected_ranges = _extract_affected_ranges(cve)
    if not affected_ranges:
        return None

    severity, metadata = _extract_preferred_cvss(cve)
    metadata = {**_extract_base_metadata(cve), **metadata}

    return VulnerabilityRecord(
        advisory_id=cve["id"],
        product=core_product_ref("moodle"),
        affected_ranges=affected_ranges,
        summary=_extract_summary(cve),
        severity=severity,
        source=source,
        references=_extract_references(cve),
        metadata=metadata,
    )


def load_records_from_file(
    path: str | Path,
    *,
    source: str = "nvd-moodle-core-db",
) -> list[VulnerabilityRecord]:
    """Reads the Moodle NVD-like advisory DB and returns normalized vulnerability records."""

    payload = _load_json_file(path)
    records: list[VulnerabilityRecord] = []

    for entry in _iter_payload_entries(payload):
        record = advisory_record_from_entry(entry, source=source)
        if record is not None:
            records.append(record)

    return records


def load_core_records(
    path: str | Path | None = None,
    *,
    source: str = "nvd-moodle-core-db",
) -> list[VulnerabilityRecord]:
    """Readable alias for loading the bundled Moodle core advisory DB."""

    resolved_path = BUNDLED_CORE_ADVISORY_DB_PATH if path is None else path
    return load_records_from_file(resolved_path, source=source)


__all__ = [
    "BUNDLED_CORE_ADVISORY_DB_PATH",
    "advisory_record_from_entry",
    "affected_range_from_cpe_match",
    "load_core_records",
    "load_records_from_file",
]
