"""Render built-in policy templates through the same schema as user policies."""

from __future__ import annotations

import glob
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from .config import load_config, policy_directories
from .models import PolicyTemplate
from .policy import PolicyLoadError, discover_policy_files, load_policies


@dataclass(frozen=True)
class Template:
    description: str
    path: str
    modes: tuple[str, ...] = ("audit",)
    digest: str | None = None


CATALOG = {
    "file-integrity": Template(
        "Report a changed, missing or replaced application file.",
        "/srv/app/config.yaml",
        digest="trusted baseline",
    ),
    "ssh-keys": Template(
        "Check an authorized_keys file against a reviewed baseline.",
        "/root/.ssh/authorized_keys",
        digest="trusted baseline",
    ),
    "cron": Template(
        "Review cron entries that reference temporary directories.",
        "/etc/cron.d",
    ),
    "systemd": Template(
        "Review service start commands that reference temporary directories.",
        "/etc/systemd/system",
    ),
    "upload-scripts": Template(
        "Review PHP and PHTML files in a data-only directory.",
        "/srv/uploads",
        ("audit", "approval"),
    ),
    "known-file": Template(
        "Match an unwanted file by SHA-256 in one directory.",
        "/srv/uploads",
        ("audit", "approval", "enforce"),
        "unwanted file",
    ),
}


def render(
    name: str, *, path: str | None, sha256: str | None, mode: str, policy_id: str | None
) -> PolicyTemplate:
    spec = CATALOG[name]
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

    if name in {"file-integrity", "ssh-keys"}:
        conditions = [
            {"path": raw, "sha256.notEquals": sha256},
            *[{"path": raw, "type": kind} for kind in ("missing", "symlink", "directory", "other")],
        ]
    elif name == "known-file":
        conditions = [{"path": str(target / "*"), "type": "file", "sha256.equals": sha256}]
    elif name == "upload-scripts":
        conditions = [
            {
                "paths": [
                    str(target / mask) for mask in ("*.[pP][hH][pP]", "*.[pP][hH][tT][mM][lL]")
                ],
                "type": "file",
            }
        ]
    else:
        temporary = r"/(?:var/tmp|tmp|dev/shm)/"
        if name == "cron":
            pattern = r"(?m)^[ \t]*[^#\s].*" + temporary
            mask = "*"
        else:
            pattern = r"(?m)^[ \t]*ExecStart(?:Pre|Post)?[ \t]*=.*" + temporary
            mask = "*.service"
        conditions = [{"path": str(target / mask), "type": "file", "content.regex": pattern}]

    rule = {
        "id": f"check.{name}",
        "title": spec.description,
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
    if "approval" in spec.modes:
        rule["response"] = {"actions": [{"type": "file.quarantine", "from": "matched.files"}]}
        rule["safety"] = {"maxActionsPerRun": 5, "rollback": "required"}
    try:
        return PolicyTemplate.model_validate(
            {
                "apiVersion": "disinfect.dev/v1alpha1",
                "kind": "PolicyTemplate",
                "metadata": {
                    "id": policy_id if policy_id is not None else f"local.{name}",
                    "name": spec.description,
                    "version": "1.0.0",
                },
                "defaults": {"mode": mode, "severity": "high"},
                "rules": [rule],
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
