"""Strict public models for the initial policy and finding contracts."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


OperatingMode = Literal["audit", "approval", "enforce", "disabled"]
Severity = Literal["info", "low", "medium", "high", "critical"]


class Metadata(StrictModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]+$")
    name: str = Field(min_length=1)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
    description: str | None = None
    tags: list[str] = Field(default_factory=list)


class Defaults(StrictModel):
    mode: OperatingMode = "audit"
    severity: Severity = "medium"
    onError: Literal["alert", "ignore"] = "alert"


class Detection(StrictModel):
    primitive: Literal["file", "file.hash"]
    where: dict[str, Any]

    @model_validator(mode="after")
    def validate_conditions(self) -> Detection:
        supported = {
            "path",
            "paths",
            "exists",
            "type",
            "owner",
            "group",
            "mode",
            "size",
            "sha256.equals",
            "sha256.notEquals",
            "content.regex",
        }
        unknown = set(self.where) - supported
        if unknown:
            raise ValueError(f"unsupported condition(s): {', '.join(sorted(unknown))}")
        has_path = "path" in self.where
        has_paths = "paths" in self.where
        if has_path == has_paths:
            raise ValueError("detection requires exactly one of 'path' or non-empty 'paths'")
        if has_path and not isinstance(self.where["path"], str):
            raise ValueError("'path' must be a string")
        paths = self.where.get("paths")
        if has_paths and not (
            isinstance(paths, list) and bool(paths) and all(isinstance(item, str) for item in paths)
        ):
            raise ValueError("'paths' must be a non-empty string list")
        for path in paths if has_paths else [self.where["path"]]:
            if not path.strip() or "\x00" in path:
                raise ValueError("paths must be non-empty and contain no NUL bytes")
        if "exists" in self.where and not isinstance(self.where["exists"], bool):
            raise ValueError("'exists' must be a boolean")
        if "type" in self.where and self.where["type"] not in (
            "file",
            "directory",
            "symlink",
            "other",
            "missing",
        ):
            raise ValueError("'type' is not a supported file type")
        for key in ("owner", "group", "mode", "size"):
            value = self.where.get(key)
            if key in self.where and (
                not isinstance(value, int) or isinstance(value, bool) or value < 0
            ):
                raise ValueError(f"'{key}' must be a non-negative integer")
        for key in ("sha256.equals", "sha256.notEquals"):
            value = self.where.get(key)
            if key in self.where and (
                not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None
            ):
                raise ValueError(f"'{key}' must be a lowercase SHA-256 digest")
        if "content.regex" in self.where:
            value = self.where["content.regex"]
            if not isinstance(value, str):
                raise ValueError("'content.regex' must be a string")
            try:
                re.compile(value)
            except (re.error, OverflowError) as exc:
                raise ValueError(f"invalid 'content.regex': {exc}") from exc
        return self


class DetectionGroup(StrictModel):
    all: list[Detection] | None = None
    any: list[Detection] | None = None

    @model_validator(mode="after")
    def exactly_one_operator(self) -> DetectionGroup:
        if (self.all is None) == (self.any is None):
            raise ValueError("detect must contain exactly one of 'all' or 'any'")
        values = self.all if self.all is not None else self.any
        if not values:
            raise ValueError("detect group cannot be empty")
        return self


class Action(StrictModel):
    type: Literal[
        "alert.emit",
        "process.stop",
        "process.kill",
        "systemd.stop",
        "systemd.disable",
        "systemd.mask",
        "file.quarantine",
        "file.restore",
        "file.permissions.set",
        "cron.entry.remove",
        "ssh.key.remove",
        "user.lock",
        "network.isolate",
    ]
    source: str | None = Field(default=None, alias="from")
    target: str | None = None


class Response(StrictModel):
    mode: OperatingMode | None = None
    actions: list[Action] = Field(default_factory=list)


class Safety(StrictModel):
    maxActionsPerRun: int = Field(default=0, ge=0)
    rollback: Literal["required", "optional", "unavailable"] = "optional"
    requireApproval: bool = False
    protectedPaths: list[str] = Field(default_factory=list)


class Rule(StrictModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]+$")
    title: str = Field(min_length=1)
    enabled: bool = True
    severity: Severity | None = None
    confidence: Literal["low", "medium", "high"] = "high"
    detect: DetectionGroup
    response: Response = Field(default_factory=Response)
    safety: Safety = Field(default_factory=Safety)

    def effective_mode(self, default: OperatingMode, agent: OperatingMode) -> OperatingMode:
        modes = (agent, default, self.response.mode or default)
        for mode in ("disabled", "audit", "approval"):
            if mode in modes:
                return mode
        return "approval" if self.safety.requireApproval else "enforce"

    @model_validator(mode="after")
    def validate_protected_paths(self) -> Rule:
        for path in self.safety.protectedPaths:
            if not Path(path).is_absolute() or "\x00" in path or ".." in Path(path).parts:
                raise ValueError("protectedPaths must be absolute paths without '..'")
        return self


class PolicyTemplate(StrictModel):
    apiVersion: Literal["disinfect.dev/v1alpha1"]
    kind: Literal["PolicyTemplate"]
    metadata: Metadata
    defaults: Defaults = Field(default_factory=Defaults)
    rules: list[Rule] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_rule_ids(self) -> PolicyTemplate:
        ids = [rule.id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule IDs must be unique within a template")
        for rule in self.rules:
            mode = rule.effective_mode(self.defaults.mode, "enforce")
            if not rule.enabled or mode in ("disabled", "audit") or not rule.response.actions:
                continue
            actions = rule.response.actions
            if actions != [Action(type="file.quarantine", **{"from": "matched.files"})]:
                raise ValueError(
                    f"{rule.id}: active response requires file.quarantine from matched.files"
                )
            if not rule.safety.maxActionsPerRun or rule.safety.rollback == "unavailable":
                raise ValueError(
                    f"{rule.id}: quarantine requires maxActionsPerRun > 0 and rollback support"
                )
            detections = rule.detect.all or rule.detect.any
            if len(detections) != 1 or detections[0].where.get("type") != "file":
                raise ValueError(f"{rule.id}: quarantine requires one detection with type: file")
            where = detections[0].where
            for path in where.get("paths") or [where["path"]]:
                if (
                    not Path(path).is_absolute()
                    or ".." in Path(path).parts
                    or path.startswith("//")
                ):
                    raise ValueError(f"{rule.id}: quarantine requires absolute paths without '..'")
            if mode == "enforce" and "sha256.equals" not in where:
                raise ValueError(f"{rule.id}: automatic quarantine requires sha256.equals")
        return self


class FileFact(StrictModel):
    path: str
    exists: bool
    type: Literal["file", "directory", "symlink", "other", "missing"]
    owner: int | None = None
    group: int | None = None
    mode: int | None = None
    size: int | None = None
    sha256: str | None = None
    content: str | None = None
    error: str | None = None


class Finding(StrictModel):
    finding_id: str
    policy_id: str
    policy_version: str
    rule_id: str
    title: str
    severity: Severity
    confidence: Literal["low", "medium", "high"]
    mode: OperatingMode
    evidence: list[FileFact]
    proposed_actions: list[Action]


@dataclass(frozen=True)
class CollectionError:
    """Something a rule could not inspect. Its absence from the findings proves nothing."""

    policy_id: str
    rule_id: str
    path: str
    message: str
    # Earlier evidence at or below this path cannot be considered resolved.
    scope: str

    def as_dict(self) -> dict[str, str]:
        return {
            "policy_id": self.policy_id,
            "rule_id": self.rule_id,
            "path": self.path,
            "error": self.message,
        }


class AgentSettings(StrictModel):
    mode: Literal["audit", "approval", "enforce"] = "audit"


class ContainmentSettings(StrictModel):
    allowedDirectories: list[str] = Field(default_factory=list)
    maxActionsPerRun: int = Field(default=10, ge=1, le=1000)

    @model_validator(mode="after")
    def validate_directories(self) -> ContainmentSettings:
        for directory in self.allowedDirectories:
            path = Path(directory)
            if (
                not path.is_absolute()
                or directory.startswith("//")
                or "\x00" in directory
                or os.path.normpath(directory) != directory
                or directory == "/"
                or path.parts[1]
                in {
                    "bin",
                    "boot",
                    "dev",
                    "etc",
                    "lib",
                    "lib64",
                    "proc",
                    "run",
                    "sbin",
                    "sys",
                    "usr",
                }
            ):
                raise ValueError(f"unsafe containment directory: {directory!r}")
        return self


class PolicySettings(StrictModel):
    directories: list[str] = Field(default_factory=list)


class EventSettings(StrictModel):
    backend: Literal["sqlite"] = "sqlite"
    database: str = "state/disinfect.db"
    hashChain: Literal[True] = True


class AgentConfiguration(StrictModel):
    apiVersion: Literal["disinfect.dev/v1alpha1"]
    kind: Literal["AgentConfiguration"]
    agent: AgentSettings = Field(default_factory=AgentSettings)
    containment: ContainmentSettings = Field(default_factory=ContainmentSettings)
    policies: PolicySettings = Field(default_factory=PolicySettings)
    events: EventSettings = Field(default_factory=EventSettings)

    @model_validator(mode="after")
    def require_allowlist(self) -> AgentConfiguration:
        if self.agent.mode != "audit" and not self.containment.allowedDirectories:
            raise ValueError("active modes require containment.allowedDirectories")
        return self
