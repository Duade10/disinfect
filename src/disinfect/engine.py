"""Deterministic audit-only evaluator."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .collector import canonical_path, collect_file
from .models import Detection, FileFact, Finding, PolicyTemplate, Rule


class UnsupportedCondition(ValueError):
    pass


def _paths(where: dict[str, Any]) -> list[str]:
    if "path" in where and isinstance(where["path"], str):
        return [where["path"]]
    if "paths" in where and isinstance(where["paths"], list) and all(
        isinstance(item, str) for item in where["paths"]
    ):
        return where["paths"]
    raise UnsupportedCondition("file detection requires 'path' or string-list 'paths'")


def _match(fact: FileFact, where: dict[str, Any]) -> bool:
    supported = {"path", "paths", "exists", "type", "owner", "mode", "size", "sha256.equals", "sha256.notEquals", "content.regex"}
    unknown = set(where) - supported
    if unknown:
        raise UnsupportedCondition(f"unsupported condition(s): {', '.join(sorted(unknown))}")
    checks: list[bool] = []
    for key, expected in where.items():
        if key in {"path", "paths"}:
            continue
        if key == "sha256.equals":
            checks.append(fact.sha256 == expected)
        elif key == "sha256.notEquals":
            checks.append(fact.sha256 != expected)
        elif key == "content.regex":
            checks.append(fact.content is not None and re.search(str(expected), fact.content) is not None)
        else:
            checks.append(getattr(fact, key) == expected)
    return all(checks)


def evaluate_detection(detection: Detection) -> tuple[bool, list[FileFact]]:
    where = detection.where
    wants_hash = detection.primitive == "file.hash" or any(key.startswith("sha256.") for key in where)
    wants_content = "content.regex" in where
    facts = [
        collect_file(canonical_path(path), include_hash=wants_hash, include_content=wants_content)
        for path in sorted(set(_paths(where)))
    ]
    matching = [fact for fact in facts if _match(fact, where)]
    return bool(matching), matching


def _finding_id(policy: PolicyTemplate, rule: Rule, evidence: list[FileFact]) -> str:
    identity = {
        "policy": policy.metadata.id,
        "version": policy.metadata.version,
        "rule": rule.id,
        "resources": sorted(fact.path for fact in evidence),
    }
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:20]
    return f"F-{digest}"


def evaluate(policy: PolicyTemplate) -> list[Finding]:
    findings: list[Finding] = []
    for rule in sorted(policy.rules, key=lambda item: item.id):
        requested_mode = rule.response.mode or policy.defaults.mode
        mode_rank = {"audit": 0, "approval": 1, "enforce": 2}
        if requested_mode == "disabled":
            mode = "disabled"
        else:
            mode = min(
                (policy.defaults.mode, requested_mode),
                key=lambda item: mode_rank.get(item, -1),
            )
        if not rule.enabled or mode == "disabled":
            continue
        detections = rule.detect.all if rule.detect.all is not None else rule.detect.any
        assert detections is not None
        results = [evaluate_detection(detection) for detection in detections]
        matched = all(result[0] for result in results) if rule.detect.all is not None else any(result[0] for result in results)
        if not matched:
            continue
        evidence_by_path = {
            fact.path: fact for result_matched, facts in results if result_matched for fact in facts
        }
        evidence = [evidence_by_path[path] for path in sorted(evidence_by_path)]
        findings.append(
            Finding(
                finding_id=_finding_id(policy, rule, evidence),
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
