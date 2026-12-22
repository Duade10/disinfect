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


@pytest.mark.parametrize("obstacle", ["non_utf8", "unreadable", "many", "changing"])
def test_one_bad_file_does_not_shield_others(setup_agent, monkeypatch, obstacle):
    run, target, _, _, _ = setup_agent
    blocked = target.parent / "a-blocked"
    if obstacle == "non_utf8":
        with open(os.fsencode(target.parent) + b"/bad-\xff", "wb"):
            pass
    elif obstacle == "many":
        for index in range(1001):
            (target.parent / f"f{index}").touch()
    else:
        blocked.touch()
        original = os.open

        def refuse(path, *args, **kwargs):
            if path == blocked:
                raise OSError("Permission denied" if obstacle == "unreadable" else "file changed")
            return original(path, *args, **kwargs)

        monkeypatch.setattr(os, "open", refuse)
    status = 1 if obstacle == "many" else 2
    result = run("scan", "--format", "json", status=status)
    assert len(result["quarantined"]) == 1 and not target.exists()
    assert bool(result["errors"]) == (obstacle != "many")
    if result["errors"]:
        assert "scan.incomplete" in run("events", "list")


@pytest.mark.parametrize("limit", ["rule", "agent"])
def test_automatic_containment_works_up_to_the_limit(setup_agent, limit):
    run, target, _, agent, rule = setup_agent
    rule["safety"]["maxActionsPerRun"] = 2 if limit == "rule" else 5
    agent["containment"]["maxActionsPerRun"] = 5 if limit == "rule" else 2
    for name in ("b", "c", "e"):
        (target.parent / name).write_bytes(b"sample")
    result = run("scan", "--format", "json", status=2)
    assert len(result["quarantined"]) == 2 and "2 file(s) left" in result["response_error"]
    result = run("scan", "--format", "json", status=1)
    assert len(result["quarantined"]) == 2 and not list(target.parent.iterdir())
    run("scan")


@pytest.mark.parametrize("obstacle", ["hardlink", "protected"])
def test_unmovable_files_neither_block_nor_consume_the_limit(setup_agent, tmp_path, obstacle):
    run, target, _, _, rule = setup_agent
    decoy = target.parent / "a-decoy"
    decoy.write_bytes(b"sample")
    if obstacle == "hardlink":
        os.link(decoy, tmp_path / "link")
    else:
        rule["safety"]["protectedPaths"] = [str(decoy)]
    result = run("scan", "--format", "json", status=2)
    assert len(result["quarantined"]) == 1 and str(decoy) in result["response_error"]
    assert decoy.exists() and not target.exists()


def test_approval_over_the_limit_moves_nothing(setup_agent):
    run, target, _, agent, _ = setup_agent
    agent["agent"]["mode"] = "approval"
    (target.parent / "second").write_bytes(b"sample")
    [finding] = run("scan", "--format", "json", status=1)["findings"]
    assert "exceeds" in run("quarantine", "apply", finding["finding_id"], status=2)
    assert len(list(target.parent.iterdir())) == 2


@pytest.mark.parametrize("option", ["audit", "policy"])
def test_preview_keeps_pending_approval(setup_agent, option):
    run, target, state, agent, rule = setup_agent
    agent["agent"]["mode"] = "approval"
    where = rule["detect"]["all"][0]["where"]
    del where["sha256.equals"]
    rule["detect"]["all"][0]["primitive"] = "file"
    rule["safety"]["requireApproval"] = True
    [finding] = run("scan", "--format", "json", status=1)["findings"]
    args = ["--audit"]
    if option == "policy":
        args = ["--policy", str(state.parent / "policies.d/test.yaml")]
    preview = run("scan", *args, "--format", "json", status=1)
    assert preview["mode"] == preview["findings"][0]["mode"] == "audit"
    assert preview["findings"][0]["finding_id"] == finding["finding_id"]
    assert preview["transitions"]["resolved"] == 0 and target.exists()
    run("quarantine", "apply", finding["finding_id"])
    assert not target.exists()


def test_unrepresentable_file_name_is_reported(setup_agent):
    run, target, _, _, _ = setup_agent
    os.rename(target, os.fsencode(target.parent) + b"/bad-\xff")
    assert "non-UTF-8" in run("scan", status=2)
    assert "scan.incomplete" in run("events", "list")
