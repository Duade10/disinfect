"""Agent configuration loading and initialization."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from .models import AgentConfiguration

DEFAULT_CONFIG_PATH = Path("/etc/disinfect/config.yaml")


class ConfigurationError(ValueError):
    """Raised when agent configuration is missing or invalid."""


def load_config(path: Path) -> AgentConfiguration:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigurationError(f"configuration not found: {path}; run 'disinfect init'") from exc
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"cannot read configuration {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigurationError(f"configuration {path} must contain a YAML mapping")
    try:
        return AgentConfiguration.model_validate(raw)
    except ValidationError as exc:
        raise ConfigurationError(str(exc)) from exc


def resolve_path(config_path: Path, value: str) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = config_path.parent / path
    return path.resolve()


def database_path(config_path: Path, config: AgentConfiguration) -> Path:
    return resolve_path(config_path, config.events.database)


def policy_directories(config_path: Path, config: AgentConfiguration) -> list[Path]:
    return [resolve_path(config_path, item) for item in config.policies.directories]


def write_default_config(path: Path, state_directory: Path, *, force: bool = False) -> None:
    if path.exists() and not force:
        raise ConfigurationError(f"configuration already exists: {path}; use --force to replace it")
    resolved_state = state_directory.resolve()
    policy_directory = path.parent / "policies.d"
    document = {
        "apiVersion": "disinfect.dev/v1alpha1",
        "kind": "AgentConfiguration",
        "agent": {"mode": "audit"},
        "policies": {"directories": [str(policy_directory)]},
        "events": {
            "backend": "sqlite",
            "database": str(resolved_state / "disinfect.db"),
            "hashChain": True,
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    policy_directory.mkdir(parents=True, exist_ok=True)
    resolved_state.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
