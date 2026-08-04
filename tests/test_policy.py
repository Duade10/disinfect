from pathlib import Path

import pytest

from disinfect.policy import PolicyLoadError, load_policy, policy_digest


def test_example_policy_is_valid_and_digest_is_stable() -> None:
    path = Path("examples/policies/suspicious-tmp.yaml")
    policy = load_policy(path)
    assert policy.metadata.id == "local.file.suspicious-tmp"
    assert policy_digest(policy) == policy_digest(policy)


def test_unknown_keys_fail_validation(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text(
        "apiVersion: disinfect.dev/v1alpha1\n"
        "kind: PolicyTemplate\n"
        "metadata: {id: local.bad, name: Bad, version: 1.0.0, typo: true}\n"
        "rules: []\n",
        encoding="utf-8",
    )
    with pytest.raises(PolicyLoadError, match="Extra inputs are not permitted"):
        load_policy(path)


def test_duplicate_rule_ids_fail(tmp_path: Path) -> None:
    path = tmp_path / "duplicate.yaml"
    path.write_text(
        """apiVersion: disinfect.dev/v1alpha1
kind: PolicyTemplate
metadata: {id: local.duplicate, name: Duplicate, version: 1.0.0}
rules:
  - &rule
    id: file.same
    title: Same
    detect: {all: [{primitive: file, where: {path: /tmp/x, exists: true}}]}
  - *rule
""",
        encoding="utf-8",
    )
    with pytest.raises(PolicyLoadError, match="rule IDs must be unique"):
        load_policy(path)
