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


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        ("paths: []", "non-empty string list"),
        ("exists: 1", "must be a boolean"),
        ("sha256.equals: nope", "lowercase SHA-256 digest"),
        ("content.regex: '[invalid'", "invalid 'content.regex'"),
    ],
)
def test_malformed_conditions_fail_during_validation(
    tmp_path: Path, condition: str, message: str
) -> None:
    path = tmp_path / "condition.yaml"
    selector = condition if condition.startswith("paths") else f"path: /tmp/test, {condition}"
    path.write_text(
        f"""apiVersion: disinfect.dev/v1alpha1
kind: PolicyTemplate
metadata: {{id: local.condition, name: Condition, version: 1.0.0}}
rules:
  - id: file.condition
    title: Condition
    detect:
      all:
        - primitive: file
          where: {{{selector}}}
""",
        encoding="utf-8",
    )
    with pytest.raises(PolicyLoadError, match=message):
        load_policy(path)


def test_duplicate_yaml_keys_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("defaults: {mode: audit, mode: enforce}\n")
    with pytest.raises(PolicyLoadError, match="duplicate key"):
        load_policy(path)
