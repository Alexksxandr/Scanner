from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Iterable, List

from analyzers.common.component_resolution import component_metadata_payload, resolve_component_for_path
from analyzers.common.config import get_analyzer_config, get_bool, get_int, get_list
from analyzers.common.instance_iter import iter_instances
from core.context import ScanContext
from core.filesystem import join_target_path, relpath_target
from core.models import Finding, Instance, Result


DEFAULT_ENABLED_EXTENSIONS = (".php", ".phtml", ".php5", ".php7", ".inc")
DEFAULT_EXCLUDE_DIRECTORIES = (
    ".git",
    "node_modules",
    "vendor",
    "cache",
    "tmp",
    "temp",
    "logs",
    "backup",
    "backups",
)

GLOBAL_VARIABLES = ("$_GET", "$_POST", "$_COOKIE", "$_REQUEST", "$_FILES", "$_SESSION")
ADDITIONAL_GLOBALS = ("$_SERVER", "$GLOBALS", "php://input")
CONDITION_KEYWORDS = ("if", "elseif", "else", "case")
LOOP_KEYWORDS = ("for", "while", "foreach")

DISGUISE_EXECUTION = ("eval", "assert", "create_function", "call_user_func", "call_user_func_array")
COMMAND_EXECUTION = ("system", "exec", "shell_exec", "passthru", "proc_open", "popen")
FILE_ACQUISITION_FUNCTIONS = ("file_get_contents", "fopen", "copy", "move_uploaded_file", "curl_exec")
FILE_ACQUISITION_COMMANDS = ("wget", "curl", "lynx", "get", "fetch")
REVERSE_CONNECTION = ("perl", "python", "gcc", "chmod", "nohup", "nc", "bash", "sh", "/bin/sh", "/bin/bash", "netcat", "socat", "telnet", "mkfifo", "/dev/tcp")
INFO_COLLECTION_FUNCTIONS = ("phpinfo", "getcwd", "scandir", "readdir", "glob", "posix_getuid", "posix_getpwuid")
INFO_COLLECTION_COMMANDS = ("uname", "id", "ver", "sysctl", "whoami", "$OSTYPE", "pwd")
OBFUSCATION = ("base64_decode", "gzinflate", "gzuncompress", "str_rot13", "chr", "ord", "hex2bin", "pack", "unpack")
INCLUDE_FUNCTIONS = ("include", "include_once", "require", "require_once")
USER_INPUT_GLOBALS = ("$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES")
STRONG_REASONS = {
    "code_execution_with_user_input",
    "command_execution_with_user_input",
    "include_require_with_user_input",
    "obfuscation_near_code_execution",
    "process_spawn_function",
    "preg_replace_e",
    "upload_to_executable_extension",
    "command_execution_with_shell_keywords",
}
SUSPICIOUS_FILENAMES = {
    "shell.php",
    "cmd.php",
    "wso.php",
    "c99.php",
    "r57.php",
    "b374k.php",
    "upload.php",
    "up.php",
    "x.php",
    "1.php",
    "test.php",
}

STRONG_SIGNAL_PREFILTER_TOKENS = frozenset(
    (
        *DISGUISE_EXECUTION,
        *COMMAND_EXECUTION,
        "preg_replace",
        "move_uploaded_file",
        "$_GET",
        "$_POST",
        "$_REQUEST",
        "$_COOKIE",
        "$_FILES",
        "base64_decode",
        "gzinflate",
        "gzuncompress",
        "str_rot13",
        "/dev/tcp",
        "mkfifo",
    )
)

TOKEN_RE = re.compile(r"\$_[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*")
WORD_RE = re.compile(r"[A-Za-z0-9_+/=]{2,}")
USER_INPUT_PATTERN = r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)"
QUICK_CODE_INPUT_RE = re.compile(
    rf"\b(?:eval|assert|create_function|call_user_func|call_user_func_array)\s*\([^;]{{0,500}}{USER_INPUT_PATTERN}",
    re.IGNORECASE | re.DOTALL,
)
QUICK_COMMAND_INPUT_RE = re.compile(
    rf"\b(?:system|exec|shell_exec|passthru|proc_open|popen)\s*\([^;]{{0,500}}{USER_INPUT_PATTERN}",
    re.IGNORECASE | re.DOTALL,
)
QUICK_INCLUDE_INPUT_RE = re.compile(
    rf"\b(?:include|include_once|require|require_once)\b\s*\(?[^;]{{0,500}}{USER_INPUT_PATTERN}",
    re.IGNORECASE | re.DOTALL,
)
QUICK_PROCESS_SPAWN_RE = re.compile(r"\b(?:proc_open|popen)\s*\(", re.IGNORECASE)
QUICK_COMMAND_SHELL_RE = re.compile(
    r"\b(?:system|exec|shell_exec|passthru|proc_open|popen)\s*\(.{0,1200}(?:/dev/tcp|mkfifo|netcat|(?<![A-Za-z0-9_/-])nc(?![A-Za-z0-9_/-])|(?<![A-Za-z0-9_/-])bash(?![A-Za-z0-9_/-])|/bin/sh|/bin/bash)",
    re.IGNORECASE | re.DOTALL,
)
QUICK_OBFUSCATION_NEAR_EXEC_RE = re.compile(
    r"(?:\b(?:eval|assert|create_function)\s*\(.{0,500}\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(|\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(.{0,500}\b(?:eval|assert|create_function)\s*\()",
    re.IGNORECASE | re.DOTALL,
)
QUICK_MOVE_UPLOAD_RE = re.compile(
    r"\bmove_uploaded_file\s*\(.{0,800}\.(?:php\d*|phtml|phar|inc)\b",
    re.IGNORECASE | re.DOTALL,
)


@dataclass(frozen=True)
class WebShellConfig:
    enabled_extensions: frozenset[str]
    exclude_directories: frozenset[str]
    max_file_size_bytes: int | None
    max_findings: int
    max_evidence_lines: int
    max_evidence_line_length: int
    thresholds: dict[str, int]
    high_entropy_threshold: float
    long_line_threshold: int
    long_word_threshold: int
    many_superglobals_threshold: int
    complexity_count_threshold: int
    require_strong_signal: bool
    allow_weak_findings: bool
    strong_signal_prefilter: bool


def _get_config(ctx: ScanContext) -> WebShellConfig:
    cfg = get_analyzer_config(ctx, "web_shell")
    thresholds = _get_thresholds(cfg.get("thresholds"))
    return WebShellConfig(
        enabled_extensions=_normalize_extensions(get_list(cfg, "enabled_extensions", list(DEFAULT_ENABLED_EXTENSIONS))),
        exclude_directories=_normalize_excluded_dirs(get_list(cfg, "exclude_directories", list(DEFAULT_EXCLUDE_DIRECTORIES))),
        max_file_size_bytes=_get_size_limit(cfg.get("max_file_size_bytes", 10 * 1024 * 1024)),
        max_findings=get_int(cfg, "max_findings", 100, min_value=1),
        max_evidence_lines=get_int(cfg, "max_evidence_lines", 5, min_value=1),
        max_evidence_line_length=get_int(cfg, "max_evidence_line_length", 300, min_value=40),
        thresholds=thresholds,
        high_entropy_threshold=_get_float_value(cfg.get("high_entropy_threshold"), 4.8),
        long_line_threshold=get_int(cfg, "long_line_threshold", 500, min_value=80),
        long_word_threshold=get_int(cfg, "long_word_threshold", 120, min_value=30),
        many_superglobals_threshold=get_int(cfg, "many_superglobals_threshold", 3, min_value=1),
        complexity_count_threshold=get_int(cfg, "complexity_count_threshold", 12, min_value=1),
        require_strong_signal=get_bool(cfg, "require_strong_signal", True),
        allow_weak_findings=get_bool(cfg, "weak_only_findings", get_bool(cfg, "allow_weak_findings", False)),
        strong_signal_prefilter=get_bool(cfg, "strong_signal_prefilter", True),
    )


def _get_thresholds(value: Any) -> dict[str, int]:
    raw = value if isinstance(value, dict) else {}
    return {
        "medium": _coerce_int(raw.get("medium"), 3),
        "high": _coerce_int(raw.get("high"), 6),
        "critical": _coerce_int(raw.get("critical"), 9),
    }


def _coerce_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _get_float_value(value: Any, default: float) -> float:
    try:
        parsed = float(value)
    except Exception:
        return default
    return parsed if parsed > 0 else default


def _get_size_limit(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, str) and value.strip().lower() in {"", "none", "null", "off", "unlimited"}:
        return None
    try:
        parsed = int(value)
    except Exception:
        return 10 * 1024 * 1024
    return parsed if parsed > 0 else None


def _normalize_extensions(values: Iterable[Any]) -> frozenset[str]:
    normalized = []
    for value in values:
        ext = str(value or "").strip().lower()
        if not ext:
            continue
        if not ext.startswith("."):
            ext = f".{ext}"
        normalized.append(ext)
    return frozenset(normalized or DEFAULT_ENABLED_EXTENSIONS)


def _normalize_excluded_dirs(values: Iterable[Any]) -> frozenset[str]:
    return frozenset(str(value or "").strip() for value in values if str(value or "").strip())


def iter_php_files(
    ctx: ScanContext,
    root_path: str,
    *,
    extensions: frozenset[str],
    exclude_directories: frozenset[str],
    max_file_size_bytes: int | None,
    candidate_tokens: frozenset[str] | None = None,
) -> Iterable[tuple[str, str, int]]:
    if ctx.fs is None or not ctx.fs.is_dir(root_path):
        return
    if candidate_tokens:
        strong_prefilter = getattr(ctx.fs, "find_web_shell_strong_candidates", None)
        if callable(strong_prefilter):
            yield from strong_prefilter(
                root_path,
                extensions=extensions,
                excluded_dirs=exclude_directories,
                max_file_size_bytes=max_file_size_bytes,
            )
            return
        prefilter = getattr(ctx.fs, "find_files_containing_any", None)
        if callable(prefilter):
            yield from prefilter(
                root_path,
                extensions=extensions,
                excluded_dirs=exclude_directories,
                max_file_size_bytes=max_file_size_bytes,
                tokens=candidate_tokens,
            )
            return

    for entry in ctx.fs.walk(root_path, excluded_dirs=exclude_directories):
        for filename in entry.filenames:
            if PurePosixPath(filename).suffix.lower() not in extensions:
                continue
            full_path = join_target_path(entry.dirpath, filename)
            rel_path = relpath_target(full_path, root_path)
            if rel_path is None:
                continue
            size = ctx.fs.stat_size(full_path)
            if size is None:
                continue
            if max_file_size_bytes is not None and size > max_file_size_bytes:
                continue
            yield full_path, rel_path, size


def extract_web_shell_features(content: str, *, file_name: str = "", config: WebShellConfig | None = None) -> dict[str, Any]:
    cfg = config or WebShellConfig(
        enabled_extensions=frozenset(DEFAULT_ENABLED_EXTENSIONS),
        exclude_directories=frozenset(DEFAULT_EXCLUDE_DIRECTORIES),
        max_file_size_bytes=10 * 1024 * 1024,
        max_findings=100,
        max_evidence_lines=5,
        max_evidence_line_length=300,
        thresholds={"medium": 3, "high": 6, "critical": 9},
        high_entropy_threshold=4.8,
        long_line_threshold=500,
        long_word_threshold=120,
        many_superglobals_threshold=3,
        complexity_count_threshold=12,
        require_strong_signal=True,
        allow_weak_findings=False,
        strong_signal_prefilter=True,
    )
    code_content = _strip_php_comments(content)
    token_count = max(len(TOKEN_RE.findall(code_content)), 1)
    lower_content = code_content.lower()
    shell_argument_text = _command_execution_argument_text(code_content)
    lines = content.splitlines() or [content]
    words = WORD_RE.findall(code_content)
    global_counts = {name: _literal_count(code_content, name) for name in GLOBAL_VARIABLES}
    additional_global_counts = {name: _literal_count(code_content, name) for name in ADDITIONAL_GLOBALS}
    syntax_counts = {
        "if": _keyword_count(lower_content, "if"),
        "elseif": _keyword_count(lower_content, "elseif"),
        "else": _keyword_count(lower_content, "else"),
        "case": _keyword_count(lower_content, "case"),
        "for": _keyword_count(lower_content, "for"),
        "while": _keyword_count(lower_content, "while"),
        "foreach": _keyword_count(lower_content, "foreach"),
    }
    condition_count = sum(syntax_counts[name] for name in CONDITION_KEYWORDS)
    loop_count = sum(syntax_counts[name] for name in LOOP_KEYWORDS)

    function_groups = {
        "disguise_execution": _matched_functions(lower_content, DISGUISE_EXECUTION),
        "command_execution": _matched_functions(lower_content, COMMAND_EXECUTION),
        "file_acquisition": sorted(
            set(_matched_functions(lower_content, FILE_ACQUISITION_FUNCTIONS))
            | set(_matched_command_tokens(shell_argument_text, FILE_ACQUISITION_COMMANDS))
        ),
        "reverse_connection": _matched_command_tokens(shell_argument_text, REVERSE_CONNECTION),
        "information_collection": sorted(
            set(_matched_functions(lower_content, INFO_COLLECTION_FUNCTIONS))
            | set(_matched_command_tokens(shell_argument_text, INFO_COLLECTION_COMMANDS))
        ),
        "obfuscation": _matched_functions(lower_content, OBFUSCATION),
        "include_require": _matched_keywords(lower_content, INCLUDE_FUNCTIONS),
    }
    preg_replace_e = _has_preg_replace_e(code_content)
    user_input_combinations = _user_input_combinations(code_content)
    matched_keywords = sorted(
        {
            keyword
            for values in function_groups.values()
            for keyword in values
        }
    )
    if preg_replace_e:
        matched_keywords.append("preg_replace/e")

    max_line_length = max((len(line) for line in lines), default=0)
    max_word_length = max((len(word) for word in words), default=0)
    entropy = calculate_entropy(code_content)
    suspicious_filename = _is_suspicious_filename(file_name)
    dangerous_functions = set(function_groups["disguise_execution"]) | set(function_groups["command_execution"])
    small_file_with_dangerous_function = len(content.encode("utf-8", errors="ignore")) < 5 * 1024 and bool(dangerous_functions)
    move_upload_suspicious_extension = bool(
        "move_uploaded_file" in function_groups["file_acquisition"] and re.search(r"\.(?:php\d*|phtml|phar|inc)\b", lower_content)
    )
    command_execution_with_shell_keywords = bool(function_groups["command_execution"] and function_groups["reverse_connection"])
    obfuscation_near_code_execution = _has_obfuscation_near_code_execution(lower_content)

    return {
        "token_count": token_count,
        "global_variable_counts": global_counts,
        "additional_global_counts": additional_global_counts,
        "syntax_counts": syntax_counts,
        "condition_count": condition_count,
        "loop_count": loop_count,
        "condition_ratio": round(condition_count / token_count, 6),
        "loop_ratio": round(loop_count / token_count, 6),
        "abstract_features": function_groups,
        "matched_keywords": matched_keywords,
        "matched_combinations": user_input_combinations,
        "preg_replace_e": preg_replace_e,
        "move_upload_suspicious_extension": move_upload_suspicious_extension,
        "command_execution_with_shell_keywords": command_execution_with_shell_keywords,
        "obfuscation_near_code_execution": obfuscation_near_code_execution,
        "max_word_length": max_word_length,
        "max_line_length": max_line_length,
        "entropy": round(entropy, 6),
        "high_entropy": entropy >= cfg.high_entropy_threshold,
        "suspicious_filename": suspicious_filename,
        "small_file_with_dangerous_function": small_file_with_dangerous_function,
        "feature_vector": _feature_vector(
            global_counts=global_counts,
            syntax_counts=syntax_counts,
            function_groups=function_groups,
            preg_replace_e=preg_replace_e,
            max_word_length=max_word_length,
            max_line_length=max_line_length,
            entropy=entropy,
        ),
    }


def calculate_entropy(content: str) -> float:
    if not content:
        return 0.0
    counts: dict[str, int] = {}
    for char in content:
        counts[char] = counts.get(char, 0) + 1
    length = len(content)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def score_web_shell_features(features: dict[str, Any], *, config: WebShellConfig | None = None) -> tuple[int, list[str]]:
    cfg = config or _default_config()
    score = 0
    reasons: list[str] = []

    combinations = set(features.get("matched_combinations") or [])
    abstract = features.get("abstract_features") if isinstance(features.get("abstract_features"), dict) else {}
    globals_total = sum(int(value or 0) for value in (features.get("global_variable_counts") or {}).values())
    cookie_file_session = sum(
        int((features.get("global_variable_counts") or {}).get(name, 0) or 0)
        for name in ("$_COOKIE", "$_FILES", "$_SESSION")
    )
    code_input = any(item.startswith(("eval+", "assert+", "call_user_func+", "call_user_func_array+", "create_function+")) for item in combinations)
    command_input = any(item.startswith(("system+", "exec+", "shell_exec+", "passthru+", "proc_open+", "popen+")) for item in combinations)
    include_input = any(item.startswith(("include+", "include_once+", "require+", "require_once+")) for item in combinations)
    process_spawn = any(name in abstract.get("command_execution", []) for name in ("proc_open", "popen"))
    dangerous_execution = bool(abstract.get("disguise_execution") or abstract.get("command_execution"))

    if code_input:
        score += 8
        reasons.append("code_execution_with_user_input")
    if command_input:
        score += 8
        reasons.append("command_execution_with_user_input")
    if include_input:
        score += 6
        reasons.append("include_require_with_user_input")
    if features.get("preg_replace_e"):
        score += 6
        reasons.append("preg_replace_e")
    if process_spawn:
        score += 6
        reasons.append("process_spawn_function")
    if features.get("move_upload_suspicious_extension"):
        score += 6
        reasons.append("upload_to_executable_extension")
    if features.get("obfuscation_near_code_execution"):
        score += 4
        reasons.append("obfuscation_near_code_execution")
    if features.get("command_execution_with_shell_keywords"):
        score += 6
        reasons.append("command_execution_with_shell_keywords")
    if features.get("high_entropy"):
        score += 1
        reasons.append("high_entropy")
    if int(features.get("max_line_length") or 0) >= cfg.long_line_threshold:
        score += 2 if dangerous_execution else 1
        reasons.append("very_long_line")
    if abstract.get("reverse_connection") and dangerous_execution:
        score += 1
        reasons.append("reverse_shell_keywords")
    if abstract.get("information_collection"):
        score += 1
        reasons.append("information_collection_keywords")
    if globals_total >= cfg.many_superglobals_threshold:
        score += 2
        reasons.append("many_user_input_globals")
    if features.get("suspicious_filename") and (dangerous_execution or globals_total > 0):
        score += 2
        reasons.append("suspicious_filename")
    if features.get("small_file_with_dangerous_function"):
        score += 1
        reasons.append("small_file_with_dangerous_function")
    if (
        dangerous_execution
        and int(features.get("condition_count") or 0) + int(features.get("loop_count") or 0) >= cfg.complexity_count_threshold
    ):
        score += 1
        reasons.append("many_conditions_or_loops")
    if dangerous_execution and int(features.get("max_word_length") or 0) >= cfg.long_word_threshold:
        score += 1
        reasons.append("very_long_word")
    if dangerous_execution and cookie_file_session > 0:
        score += 1
        reasons.append("cookie_files_or_session_usage")

    return score, reasons


def _default_config() -> WebShellConfig:
    return WebShellConfig(
        enabled_extensions=frozenset(DEFAULT_ENABLED_EXTENSIONS),
        exclude_directories=frozenset(DEFAULT_EXCLUDE_DIRECTORIES),
        max_file_size_bytes=10 * 1024 * 1024,
        max_findings=100,
        max_evidence_lines=5,
        max_evidence_line_length=300,
        thresholds={"medium": 3, "high": 6, "critical": 9},
        high_entropy_threshold=4.8,
        long_line_threshold=500,
        long_word_threshold=120,
        many_superglobals_threshold=3,
        complexity_count_threshold=12,
        require_strong_signal=True,
        allow_weak_findings=False,
        strong_signal_prefilter=True,
    )


def has_strong_webshell_signal(features: dict[str, Any]) -> bool:
    _score, reasons = score_web_shell_features(features)
    if any(reason in STRONG_REASONS for reason in reasons):
        return True

    combinations = set(features.get("matched_combinations") or [])
    if any(
        item.startswith(
            (
                "eval+",
                "assert+",
                "call_user_func+",
                "call_user_func_array+",
                "system+",
                "exec+",
                "shell_exec+",
                "passthru+",
                "include+",
                "include_once+",
                "require+",
                "require_once+",
            )
        )
        for item in combinations
    ):
        return True

    return False


def suspicious_group_count(features: dict[str, Any]) -> int:
    groups = 0
    abstract = features.get("abstract_features") if isinstance(features.get("abstract_features"), dict) else {}
    global_counts = features.get("global_variable_counts") if isinstance(features.get("global_variable_counts"), dict) else {}
    globals_total = sum(int(value or 0) for value in global_counts.values())

    if features.get("matched_combinations"):
        groups += 1
    if abstract.get("disguise_execution") or abstract.get("command_execution"):
        groups += 1
    if abstract.get("obfuscation"):
        groups += 1
    if abstract.get("reverse_connection"):
        groups += 1
    if abstract.get("information_collection"):
        groups += 1
    if abstract.get("file_acquisition"):
        groups += 1
    if globals_total > 0 or (features.get("additional_global_counts") or {}).get("$GLOBALS"):
        groups += 1
    if features.get("high_entropy"):
        groups += 1
    if int(features.get("max_line_length") or 0) >= 500:
        groups += 1
    if features.get("suspicious_filename"):
        groups += 1
    return groups


def severity_for_score(score: int, thresholds: dict[str, int]) -> str | None:
    if score >= thresholds.get("critical", 9):
        return "critical"
    if score >= thresholds.get("high", 6):
        return "high"
    if score >= thresholds.get("medium", 3):
        return "medium"
    return None


def build_web_shell_finding(
    *,
    instance: Instance,
    file_path: str,
    relative_path: str,
    file_size: int,
    features: dict[str, Any],
    score: int,
    reasons: list[str],
    severity: str,
    content: str,
    config: WebShellConfig,
) -> Finding:
    component = resolve_component_for_path(instance, file_path)
    component_payload = component_metadata_payload(component, instance_root=instance.root_path)
    metadata: dict[str, Any] = {
        "analyzer": "web_shell",
        "score": score,
        "reasons": reasons,
        "file_path": str(file_path),
        "relative_path": relative_path,
        "file_size": file_size,
        "entropy": features["entropy"],
        "max_line_length": features["max_line_length"],
        "max_word_length": features["max_word_length"],
        "global_variable_counts": features["global_variable_counts"],
        "additional_global_counts": features["additional_global_counts"],
        "syntax_counts": features["syntax_counts"],
        "condition_count": features["condition_count"],
        "loop_count": features["loop_count"],
        "condition_ratio": features["condition_ratio"],
        "loop_ratio": features["loop_ratio"],
        "abstract_features": features["abstract_features"],
        "matched_patterns": features["matched_keywords"],
        "matched_combinations": features["matched_combinations"],
        "feature_vector": features["feature_vector"],
        "high_entropy": features["high_entropy"],
        "suspicious_filename": features["suspicious_filename"],
        "small_file_with_dangerous_function": features["small_file_with_dangerous_function"],
    }
    if component_payload:
        metadata.update(component_payload)

    return Finding(
        id="WEB-SHELL-SUSPECTED",
        kind="suspicious",
        message=f"Possible PHP web shell detected in file {relative_path}",
        severity=severity,
        instance_root=str(instance.root_path),
        component_name=component_payload.get("component_name"),
        metadata=metadata,
        evidence={
            "path": str(file_path),
            "matched_keywords": features["matched_keywords"],
            "matched_combinations": features["matched_combinations"],
            "suspicious_lines": _suspicious_lines(
                content,
                keywords=features["matched_keywords"],
                combinations=features["matched_combinations"],
                max_lines=config.max_evidence_lines,
                max_line_length=config.max_evidence_line_length,
            ),
        },
    )


class WebShellAnalyzer:
    def run(self, ctx: ScanContext, result: Result) -> List[Finding]:
        config = _get_config(ctx)
        findings: List[Finding] = []
        candidate_tokens = (
            STRONG_SIGNAL_PREFILTER_TOKENS
            if config.strong_signal_prefilter and config.require_strong_signal and not config.allow_weak_findings
            else None
        )

        for instance in iter_instances(result):
            root_path = str(getattr(instance, "root_path", "") or "").strip()
            if not root_path:
                continue
            if ctx.fs is None or not ctx.fs.is_dir(root_path):
                continue

            candidates = iter_php_files(
                ctx,
                root_path,
                extensions=config.enabled_extensions,
                exclude_directories=config.exclude_directories,
                max_file_size_bytes=config.max_file_size_bytes,
                candidate_tokens=candidate_tokens,
            )

            for file_path, relative_path, file_size, content in _iter_candidate_contents(ctx, candidates):
                if candidate_tokens and not _quick_has_strong_webshell_signal(content):
                    continue

                features = extract_web_shell_features(
                    content,
                    file_name=PurePosixPath(relative_path).name,
                    config=config,
                )
                score, reasons = score_web_shell_features(features, config=config)
                strong_signal = any(reason in STRONG_REASONS for reason in reasons) or has_strong_webshell_signal(features)
                if not strong_signal:
                    if config.require_strong_signal:
                        continue
                    if not (
                        config.allow_weak_findings
                        and score >= config.thresholds.get("high", 6)
                        and suspicious_group_count(features) >= 3
                    ):
                        continue

                severity = severity_for_score(score, config.thresholds)
                if severity is None:
                    severity = "medium"

                findings.append(
                    build_web_shell_finding(
                        instance=instance,
                        file_path=file_path,
                        relative_path=relative_path,
                        file_size=file_size,
                        features=features,
                        score=score,
                        reasons=reasons,
                        severity=severity,
                        content=content,
                        config=config,
                    )
                )
                if len(findings) >= config.max_findings:
                    return findings

        return findings


def _iter_candidate_contents(
    ctx: ScanContext,
    candidates: Iterable[tuple[str, str, int]],
) -> Iterable[tuple[str, str, int, str]]:
    if ctx.fs is None:
        return

    candidate_list = list(candidates)
    read_many = getattr(ctx.fs, "read_texts", None)
    if callable(read_many) and candidate_list:
        content_by_path: dict[str, str] = {}
        try:
            for path, content in read_many([file_path for file_path, _relative_path, _file_size in candidate_list], encoding="utf-8", errors="replace"):
                content_by_path[str(path)] = content
        except Exception:
            content_by_path = {}

        if content_by_path:
            for file_path, relative_path, file_size in candidate_list:
                content = content_by_path.get(file_path)
                if content is None:
                    try:
                        content = ctx.fs.read_text(file_path, encoding="utf-8", errors="replace")
                    except Exception:
                        continue
                yield file_path, relative_path, file_size, content
            return

    for file_path, relative_path, file_size in candidate_list:
        try:
            content = ctx.fs.read_text(file_path, encoding="utf-8", errors="replace")
        except Exception:
            continue
        yield file_path, relative_path, file_size, content


def _quick_has_strong_webshell_signal(content: str) -> bool:
    if QUICK_CODE_INPUT_RE.search(content):
        return True
    if QUICK_COMMAND_INPUT_RE.search(content):
        return True
    if QUICK_INCLUDE_INPUT_RE.search(content):
        return True
    if "preg_replace" in content.lower() and _has_preg_replace_e(content):
        return True
    if QUICK_PROCESS_SPAWN_RE.search(content):
        return True
    if QUICK_COMMAND_SHELL_RE.search(content):
        return True
    if QUICK_MOVE_UPLOAD_RE.search(content):
        return True
    return bool(QUICK_OBFUSCATION_NEAR_EXEC_RE.search(content))


def _literal_count(content: str, needle: str) -> int:
    return len(re.findall(re.escape(needle), content, flags=re.IGNORECASE))


def _strip_php_comments(content: str) -> str:
    without_blocks = re.sub(r"/\*.*?\*/", " ", content, flags=re.DOTALL)
    without_line_comments = re.sub(r"(?m)^\s*(?://|#).*$", " ", without_blocks)
    return without_line_comments


def _command_execution_argument_text(content: str) -> str:
    function_names = "|".join(re.escape(name) for name in COMMAND_EXECUTION)
    snippets = []
    for match in re.finditer(rf"\b(?:{function_names})\s*\((.{{0,1200}}?)\)", content, flags=re.IGNORECASE | re.DOTALL):
        snippets.append(match.group(1))
    return "\n".join(snippets).lower()


def _keyword_count(lower_content: str, keyword: str) -> int:
    return len(re.findall(rf"\b{re.escape(keyword)}\b", lower_content))


def _matched_functions(lower_content: str, names: Iterable[str]) -> list[str]:
    matches = []
    for name in names:
        if re.search(rf"\b{re.escape(name.lower())}\s*\(", lower_content):
            matches.append(name)
    return matches


def _matched_keywords(lower_content: str, names: Iterable[str]) -> list[str]:
    matches = []
    for name in names:
        needle = name.lower()
        if needle.startswith("$"):
            if needle in lower_content:
                matches.append(name)
            continue
        if "/" in needle:
            if needle in lower_content:
                matches.append(name)
            continue
        if re.search(rf"\b{re.escape(needle)}\b", lower_content):
            matches.append(name)
    return matches


def _matched_command_tokens(lower_text: str, names: Iterable[str]) -> list[str]:
    matches = []
    for name in names:
        needle = name.lower()
        if needle.startswith("$") or "/" in needle:
            if needle in lower_text:
                matches.append(name)
            continue
        if re.search(rf"(?<![A-Za-z0-9_/-]){re.escape(needle)}(?![A-Za-z0-9_/-])", lower_text):
            matches.append(name)
    return matches


def _has_obfuscation_near_code_execution(lower_content: str) -> bool:
    code_exec = ("eval", "assert", "create_function")
    obfuscators = ("base64_decode", "gzinflate", "gzuncompress", "str_rot13")
    for exec_name in code_exec:
        exec_call = rf"\b{re.escape(exec_name)}\s*\("
        for obfuscator in obfuscators:
            obfuscator_call = rf"\b{re.escape(obfuscator)}\s*\("
            if re.search(rf"{exec_call}.{{0,500}}{obfuscator_call}", lower_content, flags=re.DOTALL):
                return True
            if re.search(rf"{obfuscator_call}.{{0,500}}{exec_call}", lower_content, flags=re.DOTALL):
                return True
    return False


def _has_preg_replace_e(content: str) -> bool:
    for match in re.finditer(r"\bpreg_replace\s*\(", content, flags=re.IGNORECASE):
        snippet = content[match.end() : match.end() + 800]
        pattern = _first_php_string_literal(snippet)
        if pattern is not None and _php_regex_uses_e_modifier(pattern):
            return True
    return False


def _first_php_string_literal(text: str) -> str | None:
    match = re.search(r"""(['"])((?:\\.|(?!\1).){0,700})\1""", text, flags=re.DOTALL)
    return match.group(2) if match else None


def _php_regex_uses_e_modifier(pattern: str) -> bool:
    if len(pattern) < 3:
        return False
    delimiter = pattern[0]
    if delimiter.isalnum() or delimiter.isspace() or delimiter == "\\":
        return False

    escaped = False
    closing_index = -1
    for index, char in enumerate(pattern[1:], start=1):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == delimiter:
            closing_index = index
    if closing_index <= 0:
        return False

    modifiers = []
    for char in pattern[closing_index + 1 :]:
        if not char.isalpha():
            break
        modifiers.append(char.lower())
    return "e" in modifiers


def _user_input_combinations(content: str) -> list[str]:
    combinations: list[str] = []
    for func in (*DISGUISE_EXECUTION, *COMMAND_EXECUTION):
        for source in USER_INPUT_GLOBALS:
            if _function_uses_source(content, func, source):
                combinations.append(f"{func}+{source}")
    for func in INCLUDE_FUNCTIONS:
        for source in USER_INPUT_GLOBALS:
            if _include_uses_source(content, func, source):
                combinations.append(f"{func}+{source}")
    return sorted(set(combinations))


def _function_uses_source(content: str, func: str, source: str) -> bool:
    pattern = re.compile(rf"\b{re.escape(func)}\s*\((?:[^;]{{0,500}}){re.escape(source)}", re.IGNORECASE | re.DOTALL)
    return bool(pattern.search(content))


def _include_uses_source(content: str, func: str, source: str) -> bool:
    pattern = re.compile(rf"\b{re.escape(func)}\b\s*\(?(?:[^;]{{0,500}}){re.escape(source)}", re.IGNORECASE | re.DOTALL)
    return bool(pattern.search(content))


def _is_suspicious_filename(file_name: str) -> bool:
    lower_name = str(file_name or "").strip().lower()
    if lower_name in SUSPICIOUS_FILENAMES:
        return True
    return bool(re.fullmatch(r"\d+\.php", lower_name))


def _feature_vector(
    *,
    global_counts: dict[str, int],
    syntax_counts: dict[str, int],
    function_groups: dict[str, list[str]],
    preg_replace_e: bool,
    max_word_length: int,
    max_line_length: int,
    entropy: float,
) -> dict[str, Any]:
    return {
        "F1_get_count": global_counts["$_GET"],
        "F2_post_count": global_counts["$_POST"],
        "F3_cookie_count": global_counts["$_COOKIE"],
        "F4_request_count": global_counts["$_REQUEST"],
        "F5_files_count": global_counts["$_FILES"],
        "F6_session_count": global_counts["$_SESSION"],
        "F7_if_count": syntax_counts["if"],
        "F8_elseif_count": syntax_counts["elseif"],
        "F9_else_count": syntax_counts["else"],
        "F10_case_count": syntax_counts["case"],
        "F11_for_count": syntax_counts["for"],
        "F12_while_count": syntax_counts["while"],
        "F13_foreach_count": syntax_counts["foreach"],
        "F14_disguise_execution_count": len(function_groups["disguise_execution"]) + int(preg_replace_e),
        "F15_file_acquisition_count": len(function_groups["file_acquisition"]),
        "F16_reverse_connection_count": len(function_groups["reverse_connection"]),
        "F17_information_collection_count": len(function_groups["information_collection"]),
        "F18_max_word_length": max_word_length,
        "F19_max_line_length": max_line_length,
        "F20_entropy": round(entropy, 6),
    }


def _suspicious_lines(
    content: str,
    *,
    keywords: list[str],
    combinations: list[str],
    max_lines: int,
    max_line_length: int,
) -> list[str]:
    strong_keywords = {
        *(item.lower() for item in DISGUISE_EXECUTION),
        *(item.lower() for item in COMMAND_EXECUTION),
        *(item.lower() for item in OBFUSCATION),
        "preg_replace/e",
        "move_uploaded_file",
        "$globals",
        "password",
    }
    needles = {item.lower() for item in keywords if item and item.lower() in strong_keywords}
    for combination in combinations:
        for part in combination.split("+"):
            needles.add(part.lower())
    lines: list[str] = []
    for raw_line in content.splitlines():
        lower_line = raw_line.lower()
        if _is_noise_evidence_line(lower_line):
            continue
        if not any(needle in lower_line for needle in needles):
            continue
        line = raw_line.strip()
        if len(line) > max_line_length:
            line = f"{line[:max_line_length]}..."
        lines.append(line)
        if len(lines) >= max_lines:
            break
    return lines


def _is_noise_evidence_line(lower_line: str) -> bool:
    stripped = lower_line.strip()
    if not stripped:
        return True
    if any(token in stripped for token in ("copyright", "@copyright", "@license", "gnu general public license", "gpl")):
        return True
    return False


__all__ = [
    "WebShellAnalyzer",
    "build_web_shell_finding",
    "calculate_entropy",
    "extract_web_shell_features",
    "iter_php_files",
    "score_web_shell_features",
    "severity_for_score",
    "has_strong_webshell_signal",
    "suspicious_group_count",
]
