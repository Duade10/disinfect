"""Policy loading and canonicalization."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import yaml
from pydantic import ValidationError

from .models import PolicyTemplate


class PolicyLoadError(ValueError):
    """Raised when a policy cannot be parsed or validated."""


def load_policy(path: Path) -> PolicyTemplate:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyLoadError(f"cannot read policy {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyLoadError(f"policy {path} must contain a YAML mapping")
    try:
        return PolicyTemplate.model_validate(raw)
    except ValidationError as exc:
        raise PolicyLoadError(str(exc)) from exc


def policy_digest(policy: PolicyTemplate) -> str:
    canonical = json.dumps(
        policy.model_dump(by_alias=True, exclude_none=True),
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def discover_policy_files(directories: list[Path]) -> list[Path]:
    files: set[Path] = set()
    for directory in directories:
        if not directory.exists():
            raise PolicyLoadError(f"policy directory not found: {directory}")
        if not directory.is_dir():
            raise PolicyLoadError(f"policy path is not a directory: {directory}")
        for pattern in ("*.yaml", "*.yml"):
            files.update(path for path in directory.rglob(pattern) if path.is_file())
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
