from pathlib import Path

import pytest

from disinfect.config import (
    ConfigurationError,
    database_path,
    load_config,
    policy_directories,
    write_default_config,
)


def test_default_configuration_uses_explicit_audit_mode(tmp_path: Path) -> None:
    config_path = tmp_path / "etc" / "config.yaml"
    state_path = tmp_path / "state"

    write_default_config(config_path, state_path)
    config = load_config(config_path)

    assert config.agent.mode == "audit"
    assert database_path(config_path, config) == state_path / "disinfect.db"
    assert policy_directories(config_path, config) == [config_path.parent / "policies.d"]
    assert policy_directories(config_path, config)[0].is_dir()


def test_configuration_is_not_overwritten_without_force(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    write_default_config(config_path, tmp_path / "state")

    with pytest.raises(ConfigurationError, match="already exists"):
        write_default_config(config_path, tmp_path / "other-state")


def test_unknown_configuration_keys_are_rejected(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """apiVersion: disinfect.dev/v1alpha1
kind: AgentConfiguration
agent: {mode: audit, unsafe: true}
""",
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError, match="Extra inputs are not permitted"):
        load_config(config_path)


def test_enforcement_mode_requires_allowed_directories(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """apiVersion: disinfect.dev/v1alpha1
kind: AgentConfiguration
agent: {mode: enforce}
""",
        encoding="utf-8",
    )

    with pytest.raises(
        ConfigurationError, match="active modes require containment.allowedDirectories"
    ):
        load_config(config_path)


def test_relative_init_works_from_another_directory(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    write_default_config(Path(".disinfect/config.yaml"), Path(".disinfect/state"))
    config_path = tmp_path / ".disinfect/config.yaml"
    monkeypatch.chdir(tmp_path.parent)
    config = load_config(config_path)
    assert policy_directories(config_path, config) == [tmp_path / ".disinfect/policies.d"]
    assert database_path(config_path, config) == tmp_path / ".disinfect/state/disinfect.db"


def test_database_symlink_is_rejected(tmp_path: Path) -> None:
    from disinfect.store import StateError, StateStore

    config = tmp_path / "config.yaml"
    state = tmp_path / "state"
    write_default_config(config, state)
    with StateStore(state / "other.db"):
        pass
    (state / "disinfect.db").symlink_to(state / "other.db")
    with pytest.raises(StateError, match="regular database file"):
        StateStore(database_path(config, load_config(config)))
