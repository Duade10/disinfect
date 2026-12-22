"""Policy loading and canonicalization."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import yaml
from pydantic import ValidationError

from .models import PolicyTemplate
from .yaml_loader import read_yaml


class PolicyLoadError(ValueError):
    """Raised when a policy cannot be parsed or validated."""


def load_policy(path: Path) -> PolicyTemplate:
    try:
        raw = read_yaml(path)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise PolicyLoadError(f"cannot read policy {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyLoadError(f"policy {path} must contain a YAML mapping")
    try:
        return PolicyTemplate.model_validate(raw)
    except ValidationError as exc:
        raise PolicyLoadError(f"{path}: {exc}") from exc


def policy_digest(policy: PolicyTemplate) -> str:
    canonical = json.dumps(
        policy.model_dump(by_alias=True, exclude_none=True),
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def discover_policy_files(directories: list[Path]) -> list[Path]:
    def fail(error: OSError) -> None:
        raise PolicyLoadError(f"cannot traverse policy directory: {error}") from error

    files: set[Path] = set()
    for directory in directories:
        if not directory.exists():
            raise PolicyLoadError(f"policy directory not found: {directory}")
        if not directory.is_dir():
            raise PolicyLoadError(f"policy path is not a directory: {directory}")
        for root, _, names in os.walk(directory, onerror=fail):
            for name in names:
                if name.endswith((".yaml", ".yml")):
                    path = Path(root) / name
                    if path.is_symlink() or not path.is_file():
                        raise PolicyLoadError(f"expected a regular policy file: {path}")
                    files.add(path)
    return sorted(files)


def load_policies(paths: list[Path]) -> list[PolicyTemplate]:
    policies = [load_policy(path) for path in sorted(set(paths))]
    seen: dict[str, str] = {}
    for policy in policies:
        previous = seen.get(policy.metadata.id)
        if previous is not None:
            raise PolicyLoadError(
                f"duplicate policy ID {policy.metadata.id!r}: versions {previous} and "
                f"{policy.metadata.version}"
            )
        seen[policy.metadata.id] = policy.metadata.version
    return sorted(policies, key=lambda item: (item.metadata.id, item.metadata.version))
