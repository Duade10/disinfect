from pathlib import Path

from disinfect.models import PolicyTemplate
from disinfect.scanner import run_scan
from disinfect.store import StateStore


def policy_for(path: Path, policy_id: str = "local.lifecycle") -> PolicyTemplate:
    return PolicyTemplate.model_validate(
        {
            "apiVersion": "disinfect.dev/v1alpha1",
            "kind": "PolicyTemplate",
            "metadata": {"id": policy_id, "name": "Lifecycle", "version": "1.0.0"},
            "defaults": {"mode": "audit", "severity": "high"},
            "rules": [
                {
                    "id": "file.present",
                    "title": "File is present",
                    "detect": {
                        "all": [
                            {
                                "primitive": "file",
                                "where": {"path": str(path), "exists": True, "type": "file"},
                            }
                        ]
                    },
                }
            ],
        }
    )


def test_finding_lifecycle_and_event_chain(tmp_path: Path) -> None:
    target = tmp_path / "payload"
    target.write_text("demo", encoding="utf-8")
    database = tmp_path / "state.db"
    policy = policy_for(target)

    with StateStore(database) as store:
        _, first, transitions, _ = run_scan(store, [policy])
        finding_id = first[0].finding_id
        assert transitions == {"opened": 1, "updated": 0, "reopened": 0, "resolved": 0}

        _, _, transitions, _ = run_scan(store, [policy])
        assert transitions["updated"] == 1

        target.unlink()
        _, findings, transitions, _ = run_scan(store, [policy])
        assert findings == []
        assert transitions["resolved"] == 1
        assert store.get_finding(finding_id)["status"] == "resolved"

        target.write_text("returned", encoding="utf-8")
        _, reopened, transitions, _ = run_scan(store, [policy])
        assert reopened[0].finding_id == finding_id
        assert transitions["reopened"] == 1
        assert store.get_finding(finding_id)["status"] == "open"

        valid, count = store.verify_event_chain()
        assert valid
        assert count == 12


def test_partial_scan_does_not_resolve_other_policy_findings(tmp_path: Path) -> None:
    first_target = tmp_path / "first"
    second_target = tmp_path / "second"
    first_target.touch()
    second_target.touch()
    first_policy = policy_for(first_target, "local.first")
    second_policy = policy_for(second_target, "local.second")

    with StateStore(tmp_path / "state.db") as store:
        run_scan(store, [first_policy, second_policy])
        second_target.unlink()
        run_scan(store, [first_policy])

        findings = store.list_findings(status="open")
        assert {item["policy_id"] for item in findings} == {"local.first", "local.second"}


def test_tampered_event_chain_is_detected(tmp_path: Path) -> None:
    target = tmp_path / "payload"
    target.touch()
    with StateStore(tmp_path / "state.db") as store:
        run_scan(store, [policy_for(target)])
        store.connection.execute(
            "UPDATE events SET payload_json = ? WHERE sequence = 1", ('{"tampered": true}',)
        )
        store.connection.commit()
        valid, verified_count = store.verify_event_chain()

    assert not valid
    assert verified_count == 0


def test_state_database_is_owner_only(tmp_path: Path) -> None:
    database = tmp_path / "state" / "disinfect.db"
    with StateStore(database):
        pass

    assert database.stat().st_mode & 0o777 == 0o600


def test_collection_failure_does_not_resolve_findings(tmp_path: Path) -> None:
    from disinfect.collector import MAX_CONTENT_BYTES

    target = tmp_path / "test.txt"
    target.write_text("marker")
    policy = policy_for(target)
    policy.rules[0].detect.all[0].where["content.regex"] = "marker"
    with StateStore(tmp_path / "state.db") as store:
        run_scan(store, [policy])
        target.write_bytes(b"x" * (MAX_CONTENT_BYTES + 1))
        _, findings, transitions, errors = run_scan(store, [policy])
        assert not findings and not transitions["resolved"]
        assert "content exceeds" in errors[0].message
        assert store.list_findings()[0]["status"] == "open"
        assert "scan.incomplete" in [event["type"] for event in store.list_events()]
        assert store.verify_event_chain()[0]


def test_event_tail_deletion_fails_verification(tmp_path: Path) -> None:
    with StateStore(tmp_path / "state.db") as store:
        assert store.verify_event_chain() == (True, 0)
        scan_id = store.start_scan([])
        store.complete_scan(scan_id, [], [])
        store.connection.execute("DELETE FROM events WHERE sequence = 2")
        assert store.verify_event_chain() == (False, 1)
        store.connection.execute("DELETE FROM events")
        assert store.verify_event_chain() == (False, 0)


def test_unrelated_files_are_untouched(tmp_path: Path) -> None:
    import sqlite3

    import pytest

    from disinfect.store import StateError

    path = tmp_path / "other"
    path.write_bytes(b"ordinary file")
    path.chmod(0o644)
    with pytest.raises(StateError):
        StateStore(path)
    assert path.stat().st_mode & 0o777 == 0o644
    assert path.read_bytes() == b"ordinary file"

    unrelated = tmp_path / "other.db"
    db = sqlite3.connect(unrelated)
    db.execute("CREATE TABLE data (key TEXT)")
    db.close()
    unrelated.chmod(0o600)
    before = unrelated.read_bytes()
    with pytest.raises(StateError, match="not a Disinfect"):
        StateStore(unrelated)
    assert unrelated.read_bytes() == before


def test_unrelated_error_does_not_keep_a_fixed_finding_open(tmp_path: Path) -> None:
    from disinfect.collector import MAX_CONTENT_BYTES

    target = tmp_path / "a.txt"
    target.write_text("marker")
    (tmp_path / "large.txt").write_bytes(b"x" * (MAX_CONTENT_BYTES + 1))
    policy = policy_for(tmp_path / "*.txt")
    policy.rules[0].detect.all[0].where["content.regex"] = "marker"
    with StateStore(tmp_path / "state.db") as store:
        _, findings, _, errors = run_scan(store, [policy])
        assert len(findings) == len(errors) == 1
        target.write_text("clean")
        _, findings, transitions, errors = run_scan(store, [policy])
        assert not findings and errors and transitions["resolved"] == 1


def test_unreadable_directory_keeps_findings_below_it_open(tmp_path: Path, monkeypatch) -> None:
    import os

    folder = tmp_path / "uploads"
    folder.mkdir()
    (folder / "a.txt").touch()
    other = tmp_path / "other"
    other.touch()
    policies = [policy_for(folder / "*.txt"), policy_for(other, "local.other")]
    scandir = os.scandir

    def denied(path):
        if str(path) == str(folder):
            raise PermissionError(13, "Permission denied", str(path))
        return scandir(path)

    with StateStore(tmp_path / "state.db") as store:
        run_scan(store, policies)
        monkeypatch.setattr(os, "scandir", denied)
        _, findings, transitions, errors = run_scan(store, policies)
        assert [f.policy_id for f in findings] == ["local.other"]
        assert not transitions["resolved"] and errors[0].path == str(folder)
