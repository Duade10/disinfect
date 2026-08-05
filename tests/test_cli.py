from pathlib import Path

from disinfect.cli import main


def test_cli_init_scan_and_history(tmp_path: Path, capsys) -> None:
    config = tmp_path / "config.yaml"
    state = tmp_path / "state"
    target = tmp_path / "payload"
    target.touch()

    assert main(["init", "--config", str(config), "--state-dir", str(state)]) == 0
    capsys.readouterr()

    policy_directory = config.parent / "policies.d"
    (policy_directory / "test.yaml").write_text(
        f"""apiVersion: disinfect.dev/v1alpha1
kind: PolicyTemplate
metadata: {{id: local.cli, name: CLI, version: 1.0.0}}
rules:
  - id: file.cli
    title: CLI target exists
    detect:
      all:
        - primitive: file
          where: {{path: {target}, exists: true, type: file}}
""",
        encoding="utf-8",
    )

    assert main(["scan", "--config", str(config)]) == 1
    scan_output = capsys.readouterr().out
    assert "1 finding(s)" in scan_output
    assert "local.cli/file.cli" in scan_output

    assert main(["findings", "list", "--config", str(config)]) == 0
    findings_output = capsys.readouterr().out
    assert "local.cli/file.cli" in findings_output

    assert main(["events", "list", "--config", str(config)]) == 0
    assert "finding.opened" in capsys.readouterr().out

    assert main(["doctor", "--config", str(config)]) == 0
    assert "event chain" in capsys.readouterr().out
