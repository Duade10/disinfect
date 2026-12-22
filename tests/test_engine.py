from pathlib import Path

import pytest

from disinfect import engine
from disinfect.engine import evaluate
from disinfect.models import PolicyTemplate


def policy_for(path: Path, *, exists: bool = True) -> PolicyTemplate:
    return PolicyTemplate.model_validate(
        {
            "apiVersion": "disinfect.dev/v1alpha1",
            "kind": "PolicyTemplate",
            "metadata": {"id": "local.test", "name": "Test", "version": "1.0.0"},
            "defaults": {"mode": "audit", "severity": "high"},
            "rules": [
                {
                    "id": "file.test",
                    "title": "Test file state",
                    "detect": {
                        "all": [
                            {
                                "primitive": "file",
                                "where": {
                                    "path": str(path),
                                    "exists": exists,
                                    "type": "file" if exists else "missing",
                                },
                            }
                        ]
                    },
                }
            ],
        }
    )


def test_existing_file_produces_stable_finding(tmp_path: Path) -> None:
    target = tmp_path / "payload"
    target.write_text("demo", encoding="utf-8")
    first = evaluate(policy_for(target))
    second = evaluate(policy_for(target))
    assert len(first) == 1
    assert first[0].finding_id == second[0].finding_id
    assert first[0].mode == "audit"


def test_non_match_produces_no_finding(tmp_path: Path) -> None:
    assert evaluate(policy_for(tmp_path / "missing")) == []


def test_hash_condition(tmp_path: Path) -> None:
    target = tmp_path / "payload"
    target.write_text("demo", encoding="utf-8")
    policy = policy_for(target)
    detection = policy.rules[0].detect.all[0]
    detection.primitive = "file.hash"
    detection.where = {
        "path": str(target),
        "sha256.equals": "2a97516c354b68848cdbd8f54a226a0a55b21ed138e207ad6c5cbb9c00aa5aea",
    }
    assert len(evaluate(policy)) == 1


def test_content_match_retains_digest_but_not_sensitive_content(tmp_path: Path) -> None:
    target = tmp_path / "payload"
    target.write_text("secret-token malicious-marker", encoding="utf-8")
    policy = policy_for(target)
    detection = policy.rules[0].detect.all[0]
    detection.where = {"path": str(target), "content.regex": "malicious-marker"}

    finding = evaluate(policy)[0]

    assert finding.evidence[0].content is None
    assert finding.evidence[0].sha256 is not None


def test_hash_mismatch_requires_a_regular_file(tmp_path: Path) -> None:
    policy = policy_for(tmp_path)
    detection = policy.rules[0].detect.all[0]
    detection.where = {
        "paths": [str(tmp_path), str(tmp_path / "absent")],
        "sha256.notEquals": "a" * 64,
    }
    assert evaluate(policy) == []


def test_glob_matches_hidden_files_but_does_not_invent_missing_paths(tmp_path: Path) -> None:
    policy = policy_for(tmp_path / "*.txt")
    assert evaluate(policy) == []
    (tmp_path / ".hidden.txt").touch()
    assert evaluate(policy)[0].evidence[0].path == str(tmp_path / ".hidden.txt")
    assert evaluate(policy_for(tmp_path / "*.absent", exists=False)) == []


def test_path_limit_is_reported_and_still_evaluates(tmp_path: Path, monkeypatch) -> None:
    for name in ("a", "b", "c"):
        (tmp_path / name).touch()
    monkeypatch.setattr(engine, "MAX_PATHS", 2)
    errors = []
    [finding] = evaluate(policy_for(tmp_path / "*"), errors=errors)
    assert len(finding.evidence) == 2
    assert "first 2 paths" in errors[0].message and errors[0].scope == "/"
    with pytest.raises(OSError, match="first 2 paths"):
        evaluate(policy_for(tmp_path / "*"))


def test_path_limit_allows_exact_count(tmp_path: Path, monkeypatch) -> None:
    for name in ("a", "b"):
        (tmp_path / name).touch()
    monkeypatch.setattr(engine, "MAX_PATHS", 2)
    assert len(evaluate(policy_for(tmp_path / "*"))[0].evidence) == 2
