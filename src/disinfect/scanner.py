"""Orchestration for deterministic multi-policy audit scans."""

from __future__ import annotations

from .engine import evaluate
from .models import CollectionError, Finding, OperatingMode, PolicyTemplate
from .store import StateStore, severity_sort


def run_scan(
    store: StateStore,
    policies: list[PolicyTemplate],
    *,
    global_mode: OperatingMode = "audit",
) -> tuple[str, list[Finding], dict[str, int], list[CollectionError]]:
    policy_ids = [policy.metadata.id for policy in policies]
    scan_id = store.start_scan(policy_ids)
    errors: list[CollectionError] = []
    try:
        findings = severity_sort(
            finding
            for policy in policies
            for finding in evaluate(policy, global_mode=global_mode, errors=errors)
        )
        # Several detections in one rule can fail on the same path.
        errors = list(dict.fromkeys(errors))
        counts = store.complete_scan(scan_id, policy_ids, findings, errors=errors)
    except Exception as exc:
        store.fail_scan(scan_id, str(exc))
        raise
    return scan_id, findings, counts, errors
