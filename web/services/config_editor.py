from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from web.services.agent_registry import AgentRegistryError, load_agents_from_payload


@dataclass(frozen=True)
class ConfigValidationResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    payload: Any | None = None


def read_text_config(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def validate_yaml_config(text: str) -> tuple[bool, list[str]]:
    _payload, errors = _parse_yaml_object(text)
    return not errors, errors


def validate_scanner_config(text: str) -> ConfigValidationResult:
    payload, errors = _parse_yaml_object(text)
    warnings: list[str] = []
    if errors:
        return ConfigValidationResult(valid=False, errors=errors, warnings=warnings)

    cms = payload.get("cms")
    if cms is not None:
        if not isinstance(cms, dict):
            errors.append("cms must be an object")
        elif "enabled" in cms and not isinstance(cms.get("enabled"), list):
            errors.append("cms.enabled must be a list")

    analyzers = payload.get("analyzers")
    if analyzers is not None:
        if not isinstance(analyzers, dict):
            errors.append("analyzers must be an object")
        else:
            if "enabled" in analyzers and not isinstance(analyzers.get("enabled"), list):
                errors.append("analyzers.enabled must be a list")
            for section_name, section_value in analyzers.items():
                if section_name == "enabled":
                    continue
                if not isinstance(section_value, dict):
                    errors.append(f"analyzers.{section_name} must be an object")

    return ConfigValidationResult(valid=not errors, errors=errors, warnings=warnings, payload=payload)


def validate_agents_config(text: str, *, source: str = "<agents.yml>") -> ConfigValidationResult:
    payload, errors = _parse_yaml_object(text)
    warnings: list[str] = []
    if errors:
        return ConfigValidationResult(valid=False, errors=errors, warnings=warnings)

    try:
        load_agents_from_payload(payload, source=source)
    except AgentRegistryError as exc:
        errors.append(str(exc))

    warnings.extend(_agent_token_warnings(payload))
    return ConfigValidationResult(valid=not errors, errors=errors, warnings=warnings, payload=payload)


def backup_config(path: Path) -> Path:
    if not path.exists():
        raise FileNotFoundError(f"Config file does not exist: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"Config path is not a file: {path}")

    backup_dir = path.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    suffix = path.suffix or ".yml"
    backup_path = backup_dir / f"{path.stem}-{timestamp}{suffix}"
    counter = 1
    while backup_path.exists():
        backup_path = backup_dir / f"{path.stem}-{timestamp}-{counter}{suffix}"
        counter += 1
    shutil.copy2(path, backup_path)
    return backup_path


def write_text_config(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _parse_yaml_object(text: str) -> tuple[dict[str, Any], list[str]]:
    try:
        import yaml  # type: ignore
    except Exception:
        try:
            from web.services.simple_yaml import loads

            payload = loads(text)
        except Exception as exc:
            return {}, [_yaml_error_message(exc)]
    else:
        try:
            payload = yaml.safe_load(text)
        except Exception as exc:
            return {}, [_yaml_error_message(exc)]

    if not isinstance(payload, dict):
        return {}, ["YAML document must be an object"]
    return payload, []


def _yaml_error_message(exc: Exception) -> str:
    mark = getattr(exc, "problem_mark", None)
    problem = str(getattr(exc, "problem", None) or exc)
    if mark is not None:
        return f"YAML parse error: {problem} at line {mark.line + 1}, column {mark.column + 1}"
    return f"YAML parse error: {problem}"


def _agent_token_warnings(payload: Any) -> list[str]:
    if not isinstance(payload, dict):
        return []
    raw_agents = payload.get("agents")
    if not isinstance(raw_agents, list):
        return []

    warnings: list[str] = []
    for index, raw_agent in enumerate(raw_agents, start=1):
        if not isinstance(raw_agent, dict):
            continue
        agent_id = str(raw_agent.get("id") or f"#{index}").strip()
        token_sources = [
            source_name
            for source_name in ("token_env", "token_file", "token")
            if _optional_text(raw_agent.get(source_name))
        ]
        if len(token_sources) > 1:
            warnings.append(
                f"Agent {agent_id} defines multiple token sources ({', '.join(token_sources)}); "
                "priority is token_env > token_file > token."
            )
        if _optional_text(raw_agent.get("token")):
            warnings.append(
                f"Agent {agent_id} uses inline token. Inline token is for dev/test only; "
                "use token_env or token_file for real deployments."
            )
    return warnings


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


__all__ = [
    "ConfigValidationResult",
    "backup_config",
    "read_text_config",
    "validate_agents_config",
    "validate_scanner_config",
    "validate_yaml_config",
    "write_text_config",
]
