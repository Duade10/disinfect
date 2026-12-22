"""Render built-in policy templates through the same schema as user policies."""

from __future__ import annotations

import glob
import os
import tempfile
from pathlib import Path

import yaml
from pydantic import ValidationError

from .catalog import REVISIONS, Check, Template
from .config import load_config, policy_directories
from .models import PolicyTemplate
from .policy import PolicyLoadError, discover_policy_files, load_policies


def _sort_key(spec: Template):
    return spec.category, spec.name, tuple(int(part) for part in spec.version.split("."))


VERSIONS = {spec.ref: spec for spec in sorted(REVISIONS, key=_sort_key)}
if len(VERSIONS) != len(REVISIONS):
    raise ValueError("duplicate template revision")
CATALOG = {spec.name: spec for spec in VERSIONS.values()}
CATEGORIES = sorted({spec.category for spec in CATALOG.values()})


def resolve(ref: str) -> Template:
    spec = CATALOG.get(ref) or VERSIONS.get(ref)
    if spec is None:
        raise PolicyLoadError(
            f"unknown template or version {ref!r}; run 'disinfect template list --all-versions'"
        )
    return spec


def _rule(spec: Template, check: Check, target: Path, sha256: str | None) -> dict:
    paths = [str(target / mask) for mask in check.files] or [str(target)]
    selector = {"paths": paths} if len(paths) > 1 else {"path": paths[0]}
    if spec.digest == "trusted baseline":
        conditions = [
            {**selector, "sha256.notEquals": sha256},
            *[{**selector, "type": kind} for kind in ("missing", "symlink", "directory", "other")],
        ]
    else:
        where = {**selector, "type": "file"}
        if sha256 is not None:
            where["sha256.equals"] = sha256
        if check.pattern is not None:
            where["content.regex"] = check.pattern
        conditions = [where]
    rule = {
        "id": f"check.{spec.name}" + (f".{check.key}" if check.key else ""),
        "title": check.title or spec.description,
        "detect": {
            "any": [
                {
                    "primitive": "file.hash"
                    if "sha256.equals" in where or "sha256.notEquals" in where
                    else "file",
                    "where": where,
                }
                for where in conditions
            ]
        },
    }
    if check.severity is not None:
        rule["severity"] = check.severity
    if "approval" in spec.modes:
        rule["response"] = {"actions": [{"type": "file.quarantine", "from": "matched.files"}]}
        rule["safety"] = {"maxActionsPerRun": 5, "rollback": "required"}
    return rule


def render(
    name: str, *, path: str | None, sha256: str | None, mode: str, policy_id: str | None
) -> PolicyTemplate:
    spec = resolve(name)
    if mode not in spec.modes:
        raise PolicyLoadError(f"{name} supports modes: {', '.join(spec.modes)}")
    if spec.digest and not sha256:
        raise PolicyLoadError(f"{name} requires --sha256 for the {spec.digest}")
    if not spec.digest and sha256 is not None:
        raise PolicyLoadError(f"{name} does not use --sha256")
    raw = spec.path if path is None else path
    target = Path(raw)
    if (
        not target.is_absolute()
        or raw.startswith("//")
        or ".." in target.parts
        or glob.has_magic(raw)
        or "\x00" in raw
        or target == Path("/")
    ):
        raise PolicyLoadError("--path must be a literal absolute path without '..' or wildcards")

    try:
        return PolicyTemplate.model_validate(
            {
                "apiVersion": "disinfect.dev/v1alpha1",
                "kind": "PolicyTemplate",
                "metadata": {
                    "id": policy_id if policy_id is not None else f"local.{spec.name}",
                    "name": spec.description,
                    "version": spec.version,
                },
                "defaults": {"mode": mode, "severity": "high"},
                "rules": [_rule(spec, check, target, sha256) for check in spec.checks],
            }
        )
    except ValidationError as exc:
        raise PolicyLoadError(str(exc)) from exc


def as_yaml(policy: PolicyTemplate) -> str:
    return yaml.safe_dump(policy.model_dump(by_alias=True, exclude_unset=True), sort_keys=False)


def install(policy: PolicyTemplate, config_path: Path) -> Path:
    config = load_config(config_path)
    directories = policy_directories(config_path, config)
    if len(directories) != 1:
        raise PolicyLoadError("install requires one policy directory; use template show to export")
    existing = load_policies(discover_policy_files(directories))
    if any(item.metadata.id == policy.metadata.id for item in existing):
        raise PolicyLoadError(f"duplicate policy ID {policy.metadata.id}; choose another --id")
    directory = directories[0]
    destination = directory / f"{policy.metadata.id}.yaml"
    # Scheduled scans must never see a partial policy. Publish without overwriting.
    with tempfile.NamedTemporaryFile("w", dir=directory, encoding="utf-8") as staging:
        staging.write(as_yaml(policy))
        staging.flush()
        os.link(staging.name, destination)
    return destination
