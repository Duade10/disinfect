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
