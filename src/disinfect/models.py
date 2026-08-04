"""Strict public models for the initial policy and finding contracts."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Metadata(StrictModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]+$")
    name: str = Field(min_length=1)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
    description: str | None = None
    tags: list[str] = Field(default_factory=list)


class Defaults(StrictModel):
    mode: Literal["audit", "approval", "enforce", "disabled"] = "audit"
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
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
        has_path = isinstance(self.where.get("path"), str)
        paths = self.where.get("paths")
        has_paths = isinstance(paths, list) and bool(paths) and all(
            isinstance(item, str) for item in paths
        )
        if has_path == has_paths:
            raise ValueError("detection requires exactly one of 'path' or non-empty 'paths'")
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
    mode: Literal["audit", "approval", "enforce", "disabled"] | None = None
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
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    confidence: Literal["low", "medium", "high"] = "high"
    detect: DetectionGroup
    response: Response = Field(default_factory=Response)
    safety: Safety = Field(default_factory=Safety)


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
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: Literal["low", "medium", "high"]
    mode: Literal["audit", "approval", "enforce", "disabled"]
    evidence: list[FileFact]
    proposed_actions: list[Action]
