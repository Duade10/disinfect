"""Deterministic evaluator. Responses are executed separately."""

from __future__ import annotations

import fnmatch
import glob
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from .collector import canonical_path, collect_file
from .models import Detection, FileFact, Finding, OperatingMode, PolicyTemplate, Rule
from .policy import policy_digest


class UnsupportedCondition(ValueError):
    pass


def _paths(where: dict[str, Any]) -> list[str]:
    if "path" in where and isinstance(where["path"], str):
        return [where["path"]]
    if (
        "paths" in where
        and isinstance(where["paths"], list)
        and all(isinstance(item, str) for item in where["paths"])
    ):
        return where["paths"]
    raise UnsupportedCondition("file detection requires 'path' or string-list 'paths'")


def _match(fact: FileFact, where: dict[str, Any]) -> bool:
    checks: list[bool] = []
    for key, expected in where.items():
        if key in {"path", "paths"}:
            continue
        if key == "sha256.equals":
            checks.append(fact.sha256 == expected)
        elif key == "sha256.notEquals":
            checks.append(fact.sha256 is not None and fact.sha256 != expected)
        elif key == "content.regex":
            checks.append(
                fact.content is not None and re.search(str(expected), fact.content) is not None
            )
        else:
            checks.append(getattr(fact, key) == expected)
    return all(checks) if checks else fact.exists


def _expand(pattern: str) -> list[str]:
    """Expand each path component without swallowing directory read failures."""
    canonical = canonical_path(pattern)
    if not glob.has_magic(canonical):
        return [canonical]
    path = Path(canonical)
    parents = [path.anchor]
    for index, part in enumerate(path.parts[1:], start=1):
        if not glob.has_magic(part):
            parents = [os.path.join(parent, part) for parent in parents]
            continue
        matches = []
        for parent in parents:
            try:
                with os.scandir(parent) as entries:
                    for entry in entries:
                        if fnmatch.fnmatchcase(entry.name, part):
                            # A wildcard directory in an upload tree must not
                            # expand through a symlink into unrelated files.
                            if index < len(path.parts) - 1 and not entry.is_dir(
                                follow_symlinks=False
                            ):
                                continue
                            matches.append(entry.path)
                            if len(matches) > 1000:
                                raise UnsupportedCondition("at most 1,000 paths per detection")
            except (FileNotFoundError, NotADirectoryError):
                continue
        parents = matches
    return parents


def evaluate_detection(
    detection: Detection, *, hash_evidence: bool = False
) -> tuple[bool, list[FileFact]]:
    where = detection.where
    wants_hash = (
        hash_evidence
        or detection.primitive == "file.hash"
        or any(key.startswith("sha256.") for key in where)
    )
    expanded_paths: set[str] = set()
    for path in _paths(where):
        expanded_paths.update(_expand(path))
        if len(expanded_paths) > 1000:
            raise UnsupportedCondition("at most 1,000 paths per detection")
    matching = []
    for path in sorted(expanded_paths):
        try:
            path.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise UnsupportedCondition(f"non-UTF-8 file name: {path!a}") from exc
        fact = collect_file(path, include_hash=wants_hash, include_content="content.regex" in where)
        if fact.error:
            raise OSError(f"{path!r}: {fact.error}")
        if _match(fact, where):
            matching.append(fact.model_copy(update={"content": None}))
    return bool(matching), matching


def _finding_id(
    policy: PolicyTemplate, rule: Rule, evidence: list[FileFact], mode: OperatingMode
) -> str:
    identity = {
        "policy": policy.metadata.id,
        "rule": rule.id,
        "resources": sorted(fact.path for fact in evidence),
    }
    if mode == "approval" and rule.response.actions:
        # A scheduled rescan must not transfer a pending approval to new bytes
        # at the same path or to a revised policy with the same version.
        identity["policy_digest"] = policy_digest(policy)
        identity["evidence"] = [fact.model_dump(mode="json") for fact in evidence]
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:20]
    return f"F-{digest}"


def evaluate(policy: PolicyTemplate, *, global_mode: OperatingMode = "audit") -> list[Finding]:
    findings: list[Finding] = []
    for rule in sorted(policy.rules, key=lambda item: item.id):
        mode = rule.effective_mode(policy.defaults.mode, global_mode)
        if not rule.enabled or mode == "disabled":
            continue
        detections = rule.detect.all if rule.detect.all is not None else rule.detect.any
        assert detections is not None
        hash_evidence = mode in {"approval", "enforce"} and bool(rule.response.actions)
        results = [
            evaluate_detection(detection, hash_evidence=hash_evidence) for detection in detections
        ]
        matched = (
            all(result[0] for result in results)
            if rule.detect.all is not None
            else any(result[0] for result in results)
        )
        if not matched:
            continue
        evidence_by_path = {
            fact.path: fact for result_matched, facts in results if result_matched for fact in facts
        }
        evidence = [evidence_by_path[path] for path in sorted(evidence_by_path)]
        findings.append(
            Finding(
                finding_id=_finding_id(policy, rule, evidence, mode),
                policy_id=policy.metadata.id,
                policy_version=policy.metadata.version,
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity or policy.defaults.severity,
                confidence=rule.confidence,
                mode=mode,
                evidence=evidence,
                proposed_actions=rule.response.actions,
            )
        )
    return findings
