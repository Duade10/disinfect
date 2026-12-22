"""Agent configuration loading and initialization."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from .models import AgentConfiguration
from .yaml_loader import read_yaml

DEFAULT_CONFIG_PATH = Path("/etc/disinfect/config.yaml")


class ConfigurationError(ValueError):
    """Raised when agent configuration is missing or invalid."""


def load_config(path: Path) -> AgentConfiguration:
    try:
        raw = read_yaml(path)
    except FileNotFoundError as exc:
        raise ConfigurationError(f"configuration not found: {path}; run 'disinfect init'") from exc
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"cannot read configuration {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigurationError(f"configuration {path} must contain a YAML mapping")
    try:
        return AgentConfiguration.model_validate(raw)
    except ValidationError as exc:
        raise ConfigurationError(f"{path}: {exc}") from exc


def resolve_path(config_path: Path, value: str, *, database: bool = False) -> Path:
    if not value.strip() or "\x00" in value:
        raise ConfigurationError("configuration paths must be non-empty and contain no NUL bytes")
    try:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = config_path.parent / path
        # Keep the last component intact so StateStore can reject symlinks.
        return path.parent.resolve() / path.name if database else path.resolve()
    except RuntimeError as exc:
        raise ConfigurationError(f"cannot resolve {value!r}: {exc}") from exc


def database_path(config_path: Path, config: AgentConfiguration) -> Path:
    return resolve_path(config_path, config.events.database, database=True)


def policy_directories(config_path: Path, config: AgentConfiguration) -> list[Path]:
    return [resolve_path(config_path, item) for item in config.policies.directories]


def write_default_config(
    path: Path,
    state_directory: Path,
    *,
    force: bool = False,
    mode: str = "audit",
    allowed_directories: list[Path] | None = None,
) -> None:
    if path.is_symlink():
        raise ConfigurationError(f"refusing to replace a symlink: {path}")
    if path.exists() and not force:
        raise ConfigurationError(f"configuration already exists: {path}; use --force to replace it")
    resolved_state = state_directory.resolve()
    policy_directory = path.parent / "policies.d"
    document = {
        "apiVersion": "disinfect.dev/v1alpha1",
        "kind": "AgentConfiguration",
        "agent": {"mode": mode},
        "policies": {"directories": [policy_directory.name]},
        "events": {
            "backend": "sqlite",
            "database": str(resolved_state / "disinfect.db"),
            "hashChain": True,
        },
    }
    if allowed_directories:
        document["containment"] = {
            "allowedDirectories": [str(p.absolute()) for p in allowed_directories]
        }
    try:
        AgentConfiguration.model_validate(document)
    except ValidationError as exc:
        raise ConfigurationError(str(exc)) from exc
    path.parent.mkdir(parents=True, exist_ok=True)
    policy_directory.mkdir(parents=True, exist_ok=True)
    resolved_state.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("w" if force else "x", encoding="utf-8") as output:
        yaml.safe_dump(document, output, sort_keys=False)
