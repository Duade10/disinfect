"""Exercise real file operations only in isolated pytest directories."""

import hashlib
import json
import os

import pytest
import yaml

from disinfect import response
from disinfect.cli import main
from disinfect.store import StateStore


def digest(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def setup_agent(tmp_path, capsys):
    config = tmp_path / "config.yaml"
    state = tmp_path / "state"
    root = tmp_path / "inbox"
    root.mkdir()
    target = root / "demo"
    target.write_bytes(b"sample")
    assert main(["init", "--config", str(config), "--state-dir", str(state)]) == 0
    capsys.readouterr()
    policy_path = tmp_path / "policies.d/test.yaml"
    agent = yaml.safe_load(config.read_text())
    agent["agent"]["mode"] = "enforce"
    agent["containment"] = {"allowedDirectories": [str(root)]}
    policy = {
        "apiVersion": "disinfect.dev/v1alpha1",
        "kind": "PolicyTemplate",
        "metadata": {"id": "local.test", "name": "Test", "version": "1.0.0"},
        "defaults": {"mode": "enforce"},
        "rules": [
            {
                "id": "test.file",
                "title": "Sample",
                "detect": {
                    "all": [
                        {
                            "primitive": "file.hash",
                            "where": {
                                "path": str(root / "*"),
                                "type": "file",
                                "sha256.equals": digest(b"sample"),
                            },
                        }
                    ]
                },
                "response": {"actions": [{"type": "file.quarantine", "from": "matched.files"}]},
                "safety": {"maxActionsPerRun": 1, "rollback": "required"},
            }
        ],
    }

    def run(*args, status=0):
        config.write_text(yaml.safe_dump(agent))
        policy_path.write_text(yaml.safe_dump(policy))
        result = main([*args, "--config", str(config)])
        out, err = capsys.readouterr()
        assert result == status, out + err
        return json.loads(out) if "--format" in args and out else out + err

    return run, target, state, agent, policy["rules"][0]


def test_detect_contain_repair(setup_agent, tmp_path):
    run, target, state, _, _ = setup_agent
    scan = run("scan", "--format", "json", status=1)
    [qid] = scan["quarantined"]
    isolated = state / "quarantine" / qid
    assert isolated.read_bytes() == b"sample" and not target.exists()
    assert isolated.parent.stat().st_mode & 0o777 == 0o700
    clean = tmp_path / "verified"
    clean.write_bytes(b"known good")
    for bad in ("bad", digest(b"sample"), digest(b"other")):
        run("repair", qid, "--source", str(clean), "--sha256", bad, status=2)
        assert not target.exists()
    good = digest(clean.read_bytes())
    run("repair", qid, "--source", str(clean), "--sha256", good)
    assert target.read_bytes() == b"known good"
    assert target.stat().st_mode & 0o777 == 0o600
    assert isolated.read_bytes() == b"sample"
    assert run("scan", "--format", "json")["transitions"]["resolved"] == 1
    [item] = run("quarantine", "list", "--format", "json")
    assert item["status"] == "repaired" and item["repair_sha256"] == good
    run("quarantine", "restore", qid, status=2)
    assert "quarantine.repaired" in run("events", "list")
    run("doctor")


def test_manual_approval_and_restore(setup_agent):
    run, target, state, agent, rule = setup_agent
    rule["safety"]["requireApproval"] = True
    where = rule["detect"]["all"][0]["where"]
    del where["sha256.equals"]
    where["content.regex"] = "sam"
    scan = run("scan", "--format", "json", status=1)
    assert not scan["quarantined"] and target.exists()
    finding_id = scan["findings"][0]["finding_id"]
    target.write_bytes(b"same marker but different")
    assert "changed" in run("quarantine", "apply", finding_id, status=2)
    assert target.read_bytes() == b"same marker but different"
    refreshed = run("scan", "--format", "json", status=1)["findings"][0]["finding_id"]
    assert refreshed != finding_id
    run("quarantine", "apply", finding_id, status=2)
    finding_id = refreshed
    agent["agent"]["mode"] = "audit"
    run("quarantine", "apply", finding_id, status=2)
    agent["agent"]["mode"] = "approval"
    run("quarantine", "apply", finding_id)
    [item] = run("quarantine", "list", "--format", "json")
    assert not target.exists()
    qid = item["id"]
    target.write_bytes(b"replacement")
    run("quarantine", "restore", qid, status=2)
    assert target.read_bytes() == b"replacement"
    target.unlink()
    run("quarantine", "restore", qid)
    assert target.read_bytes() == b"same marker but different"
    assert not (state / "quarantine" / qid).exists()
    assert "restored" in run("quarantine", "list")
    run("doctor")


def test_enforce_requires_exact_digest(setup_agent):
    run, target, _, _, rule = setup_agent
    del rule["detect"]["all"][0]["where"]["sha256.equals"]
    assert "requires sha256.equals" in run("scan", status=2)
    assert target.exists()


def test_preview_and_explicit_policy_cannot_enforce(setup_agent):
    run, target, state, agent, rule = setup_agent
    run("scan", "--audit", status=1)
    run("scan", "--policy", str(state.parent / "policies.d/test.yaml"), status=1)
    rule["response"]["mode"] = "audit"
    run("scan", status=1)
    rule["response"]["mode"] = "enforce"
    agent["agent"]["mode"] = "approval"
    assert "mode=approval" in run("scan", status=1)
    assert target.exists() and not (state / "quarantine").exists()


@pytest.mark.parametrize(
    "reason",
    [
        "protected",
        "outside",
        "rule_limit",
        "global_limit",
        "hardlink",
        "parent_symlink",
        "tampered",
    ],
)
def test_unsafe_actions_fail_closed(setup_agent, reason, tmp_path):
    run, target, state, agent, rule = setup_agent
    if reason == "protected":
        rule["safety"]["protectedPaths"] = [str(target)]
    elif reason == "outside":
        agent["containment"]["allowedDirectories"] = [str(tmp_path / "other")]
    elif reason.endswith("limit"):
        (target.parent / "second").write_bytes(b"sample")
        if reason == "global_limit":
            rule["safety"]["maxActionsPerRun"] = 2
            agent["containment"]["maxActionsPerRun"] = 1
    elif reason == "hardlink":
        os.link(target, tmp_path / "duplicate")
    elif reason == "parent_symlink":
        target.parent.rename(tmp_path / "actual")
        target.parent.symlink_to(tmp_path / "actual")
    else:
        run("scan", "--audit", status=1)
        with StateStore(state / "disinfect.db") as store, store.connection:
            store.connection.execute("UPDATE events SET payload_json='malformed' WHERE sequence=1")
    result = run("scan", "--format", "json", status=2)
    assert result["response_error"] and not result["quarantined"]
    assert target.read_bytes() == b"sample"


def test_modified_vault_file_cannot_be_restored(setup_agent):
    run, target, state, _, _ = setup_agent
    [qid] = run("scan", "--format", "json", status=1)["quarantined"]
    (state / "quarantine" / qid).write_bytes(b"tampered")
    assert "digest changed" in run("quarantine", "restore", qid, status=2)
    assert not target.exists()


def test_replacement_between_verification_and_move_is_rolled_back(setup_agent, monkeypatch):
    run, target, _, _, _ = setup_agent
    original_move = response._move

    def swap_before_move(src, name, dst, new):
        if name == target.name:
            replacement = target.parent / "new"
            replacement.write_bytes(b"innocent")
            replacement.replace(target)
        original_move(src, name, dst, new)

    monkeypatch.setattr(response, "_move", swap_before_move)
    run("scan", status=2)
    assert target.read_bytes() == b"innocent"
    assert "failed" in run("quarantine", "list")


def test_partial_response_reports_completed_ids(setup_agent, tmp_path):
    run, target, state, _, rule = setup_agent
    rule["safety"]["maxActionsPerRun"] = 2
    second = target.parent / "second"
    second.write_bytes(b"sample")
    os.link(second, tmp_path / "hardlink")
    result = run("scan", "--format", "json", status=2)
    [qid] = result["quarantined"]
    assert result["response_error"]
    assert not target.exists()
    assert (state / "quarantine" / qid).read_bytes() == b"sample"
    assert second.exists()
    run("quarantine", "restore", qid)
    assert target.read_bytes() == b"sample"


def test_repair_does_not_replace_an_existing_file(setup_agent, tmp_path):
    run, target, state, _, _ = setup_agent
    [qid] = run("scan", "--format", "json", status=1)["quarantined"]
    clean = tmp_path / "clean"
    clean.write_bytes(b"clean")
    target.symlink_to(clean)
    run("repair", qid, "--source", str(clean), "--sha256", digest(b"clean"), status=2)
    assert target.is_symlink()
    assert clean.read_bytes() == b"clean"
    assert list((state / "quarantine").iterdir()) == [state / "quarantine" / qid]


@pytest.mark.parametrize("directory", ["/", "/etc", "/usr/bin", "/tmp/../etc", "//"])
def test_init_rejects_unsafe_allowlist(tmp_path, directory):
    config = tmp_path / "config.yaml"
    assert (
        main(
            [
                "init",
                "--config",
                str(config),
                "--state-dir",
                str(tmp_path / "state"),
                "--mode",
                "enforce",
                "--allow-dir",
                directory,
            ]
        )
        == 2
    )
    assert not config.exists()


def test_restore_rejects_modified_inventory(setup_agent):
    run, target, state, _, _ = setup_agent
    [qid] = run("scan", "--format", "json", status=1)["quarantined"]
    wrong = target.parent / "wrong"
    with StateStore(state / "disinfect.db") as store, store.connection:
        store.connection.execute("UPDATE quarantines SET path = ?", (str(wrong),))
    assert "differs from event history" in run("quarantine", "restore", qid, status=2)
    assert not wrong.exists() and not target.exists()
    assert (state / "quarantine" / qid).read_bytes() == b"sample"


def test_control_characters_are_escaped_in_tables(setup_agent):
    run, target, _, _, _ = setup_agent
    target.rename(target.parent / "two\nlines")
    assert r"two\nlines" in run("scan", status=1)
    assert r"two\nlines" in run("quarantine", "list")


def test_unrepresentable_file_name_fails_scan_cleanly(setup_agent):
    run, target, _, _, _ = setup_agent
    os.rename(target, os.fsencode(target.parent) + b"/bad-\xff")
    assert "non-UTF-8" in run("scan", status=2)
    assert "scan.failed" in run("events", "list")
