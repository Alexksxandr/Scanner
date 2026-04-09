"""Общие helper-функции для analyzer engines и CMS-extensions."""

from .component_resolution import component_metadata_payload, resolve_component_for_path
from .config import (
    get_analyzer_cms_config,
    get_analyzer_config,
    get_bool,
    get_float,
    get_int,
    get_list,
    is_cms_extension_enabled,
)
from .instance_iter import iter_instances
from .path_utils import (
    file_ext,
    normalize_instance_root,
    normalize_posix_path,
    normalize_relative_config_path,
    normalize_relative_path,
    safe_relpath,
    top_dir,
)
from .summary import append_limited, compact_example, counter_to_dict
from .vuln_targets import vulnerability_target_from_component, vulnerability_target_from_instance

__all__ = [
    "append_limited",
    "compact_example",
    "component_metadata_payload",
    "counter_to_dict",
    "file_ext",
    "get_analyzer_cms_config",
    "get_analyzer_config",
    "get_bool",
    "get_float",
    "get_int",
    "get_list",
    "is_cms_extension_enabled",
    "iter_instances",
    "normalize_instance_root",
    "normalize_posix_path",
    "normalize_relative_config_path",
    "normalize_relative_path",
    "resolve_component_for_path",
    "safe_relpath",
    "top_dir",
    "vulnerability_target_from_component",
    "vulnerability_target_from_instance",
]
