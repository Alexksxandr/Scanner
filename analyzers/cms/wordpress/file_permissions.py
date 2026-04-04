"""Минимальный WordPress-sensitive file matcher для permissions engine API.

Exported contract:
- ``match_sensitive_file(rel_path: Path) -> Optional[dict[str, str]]``
- return ``None`` when the file is not considered sensitive
- otherwise return ``dict[str, str]`` with at least:
  - ``file_kind``
  - ``world_readable_severity``
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional


PUBLIC_CA_BUNDLE_PEM_NAMES = {
    "cacert.pem",
    "cacerts.pem",
    "ca-bundle.pem",
    "ca_bundle.pem",
    "cabundle.pem",
}


def match_sensitive_file(rel_path: Path) -> Optional[dict[str, str]]:
    """Возвращает ``None`` или metadata-словарь с ``file_kind`` и ``world_readable_severity``."""

    lower_name = rel_path.name.lower()

    if lower_name == "wp-config.php" and len(rel_path.parts) == 1:
        return {"file_kind": "config", "world_readable_severity": "medium"}
    if lower_name == ".env" or lower_name.startswith(".env."):
        return {"file_kind": "env", "world_readable_severity": "high"}
    if lower_name.endswith(".key"):
        return {"file_kind": "key", "world_readable_severity": "high"}
    if lower_name.endswith(".pem") and lower_name not in PUBLIC_CA_BUNDLE_PEM_NAMES:
        return {"file_kind": "pem", "world_readable_severity": "high"}
    if lower_name.endswith(".p12"):
        return {"file_kind": "pkcs12", "world_readable_severity": "high"}
    if lower_name.endswith(".jks"):
        return {"file_kind": "keystore", "world_readable_severity": "high"}
    if lower_name in {"id_rsa", "id_dsa"}:
        return {"file_kind": "private_key", "world_readable_severity": "high"}

    return None


__all__ = ["match_sensitive_file"]
