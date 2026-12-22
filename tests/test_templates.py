import hashlib
import json

import pytest

from disinfect.cli import main
from disinfect.engine import evaluate
from disinfect.policy import load_policy
from disinfect.templates import CATALOG

DIGEST = hashlib.sha256(b"fixture").hexdigest()


@pytest.mark.parametrize("name", CATALOG)
def test_preview_matches_install_and_defaults_to_audit(tmp_path, capsys, name):
    config = tmp_path / "config.yaml"
    assert main(["init", "--config", str(config), "--state-dir", str(tmp_path / "state")]) == 0
    capsys.readouterr()
    args = [name, "--path", str(tmp_path / "check")]
    if CATALOG[name].digest:
        args += ["--sha256", DIGEST]
    assert main(["template", "show", *args]) == 0
    preview = capsys.readouterr().out
    dest = tmp_path / f"policies.d/local.{name}.yaml"
    assert not dest.exists()
    install = ["template", "install", *args, "--config", str(config)]
    assert main(install) == 0
    assert dest.read_text() == preview
    assert load_policy(dest).defaults.mode == "audit"
    assert main(install) == 2
    assert dest.read_text() == preview
    assert main([*install, "--id", "extra.policy"]) == 0
    assert main(["doctor", "--config", str(config)]) == 0


@pytest.mark.parametrize(
    "args",
    [
        ["known-file", "--mode", "enforce"],
        ["known-file", "--sha256", "not-a-digest"],
        ["cron", "--mode", "approval"],
        ["upload-scripts", "--mode", "enforce"],
        ["systemd", "--path", "/srv/*"],
        ["ssh-keys", "--sha256", DIGEST, "--path", "relative"],
        ["file-integrity", "--sha256", DIGEST, "--id", "../bad"],
    ],
)
def test_unsafe_template_inputs_are_rejected(args):
    assert main(["template", "show", *args]) == 2


@pytest.mark.parametrize("name", ["file-integrity", "ssh-keys", "docker-daemon"])
def test_integrity_flags_missing_replaced_or_changed_files(tmp_path, capsys, name):
    target = tmp_path / "watched"
    path = tmp_path / "policy.yaml"
    assert main(["template", "show", name, "--path", str(target), "--sha256", DIGEST]) == 0
    path.write_text(capsys.readouterr().out)
    policy = load_policy(path)
    assert evaluate(policy)[0].evidence[0].type == "missing"
    target.write_bytes(b"fixture")
    assert evaluate(policy) == []
    target.write_bytes(b"changed")
    assert evaluate(policy)[0].evidence[0].sha256 == hashlib.sha256(b"changed").hexdigest()
    target.unlink()
    target.symlink_to(path)
    assert evaluate(policy)[0].evidence[0].type == "symlink"


@pytest.mark.parametrize(
    ("name", "filename", "line"),
    [
        ("cron", "daily", "0 4 * * * user /tmp/example"),
        ("systemd", "example.service", "ExecStartPre=/var/tmp/example"),
    ],
)
def test_temporary_path_checks_do_not_report_commented_lines(
    tmp_path, capsys, name, filename, line
):
    root = tmp_path / "monitored"
    root.mkdir()
    assert main(["template", "show", name, "--path", str(root)]) == 0
    path = tmp_path / "policy.yaml"
    path.write_text(capsys.readouterr().out)
    policy = load_policy(path)
    target = root / filename
    target.write_text("  # " + line)
    assert not evaluate(policy)
    target.write_text(line)
    [finding] = evaluate(policy)
    assert finding.evidence[0].content is None


@pytest.mark.parametrize("name", ["known-file", "upload-scripts", "wordpress-uploads"])
def test_response_template_workflow(tmp_path, capsys, name):
    root = tmp_path / "uploads"
    root.mkdir()
    target = root / "example.PhP"
    target.write_bytes(b"fixture")
    config = ["--config", str(tmp_path / "config.yaml")]
    assert (
        main(
            [
                "init",
                *config,
                "--state-dir",
                str(tmp_path / "state"),
                "--mode",
                "enforce",
                "--allow-dir",
                str(root),
            ]
        )
        == 0
    )
    args = (
        ["--mode", "enforce", "--sha256", DIGEST]
        if name == "known-file"
        else ["--mode", "approval"]
    )
    assert main(["template", "install", name, *args, "--path", str(root), *config]) == 0
    capsys.readouterr()
    assert main(["scan", *config, "--format", "json"]) == 1
    scan = json.loads(capsys.readouterr().out)
    if name != "known-file":
        assert target.exists()
        assert main(["quarantine", "apply", scan["findings"][0]["finding_id"], *config]) == 0
    assert not target.exists()
    assert main(["scan", *config]) == 0
