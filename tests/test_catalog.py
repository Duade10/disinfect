"""Verify policy output and detection on disposable fixtures, never host config."""

import hashlib
import json
from pathlib import Path

import pytest

from disinfect.cli import main
from disinfect.engine import evaluate
from disinfect.models import PolicyTemplate
from disinfect.policy import PolicyLoadError, load_policy
from disinfect.templates import CATALOG, VERSIONS, as_yaml, render


def policy(name: str, path: Path) -> PolicyTemplate:
    return render(name, path=str(path), sha256=None, mode="audit", policy_id=None)


def test_catalog_filters_and_exact_pins(capsys):
    assert (
        main(["template", "list", "--category", "linux", "--all-versions", "--format", "json"]) == 0
    )
    rows = json.loads(capsys.readouterr().out)
    assert {row["category"] for row in rows} == {"linux"}
    assert [(row["version"], row["latest"]) for row in rows if row["name"] == "systemd"] == [
        ("1.0.0", False),
        ("1.1.0", True),
    ]
    assert main(["template", "list", "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == len(CATALOG)
    assert all(row["latest"] for row in rows)
    assert {row["category"] for row in rows} == {
        "wordpress",
        "laravel",
        "docker",
        "ssh",
        "linux",
        "general",
    }
    assert main(["template", "show", "systemd@1.0.1"]) == 2
    assert "unknown template or version" in capsys.readouterr().err


@pytest.mark.parametrize("ref", VERSIONS)
def test_versions_round_trip_and_modes_are_explicit(ref, tmp_path):
    spec = VERSIONS[ref]
    for mode in ("audit", "approval", "enforce"):
        args = {
            "path": None,
            "mode": mode,
            "sha256": "1" * 64 if spec.digest else None,
            "policy_id": None,
        }
        if mode not in spec.modes:
            with pytest.raises(PolicyLoadError):
                render(ref, **args)
            continue
        result = render(ref, **args)
        assert result.metadata.id == f"local.{spec.name}"
        assert result.metadata.version == spec.version
        assert result.defaults.mode == mode
        target = tmp_path / "policy.yaml"
        target.write_text(as_yaml(result))
        assert load_policy(target) == result
        assert all(rule.effective_mode(mode, "audit") == "audit" for rule in result.rules)
        if spec.name != "known-file":
            assert mode != "enforce"


def test_install_keeps_previous_revision_and_show_uses_latest(tmp_path, capsys):
    config = ["--config", str(tmp_path / "config.yaml")]
    assert main(["init", *config, "--state-dir", str(tmp_path / "state")]) == 0
    args = ["--path", str(tmp_path)]
    assert main(["template", "install", "systemd@1.0.0", *args, *config]) == 0
    dest = tmp_path / "policies.d/local.systemd.yaml"
    before = dest.read_bytes()
    assert main(["template", "install", "systemd", *args, *config]) == 2
    assert dest.read_bytes() == before
    capsys.readouterr()
    assert main(["template", "show", "systemd", *args]) == 0
    assert capsys.readouterr().out == as_yaml(policy("systemd@1.1.0", tmp_path))
    entry = tmp_path / "example.service.d/override.conf"
    entry.parent.mkdir()
    entry.write_text("[Service]\nExecStart=/tmp/example\n")
    assert not evaluate(load_policy(dest))
    assert evaluate(policy("systemd", tmp_path))[0].evidence[0].path == str(entry)


@pytest.mark.parametrize(
    ("name", "safe", "flagged", "keys"),
    [
        (
            "wordpress-config",
            "// define('WP_DEBUG', true);\ndefine('WP_DEBUG', false);",
            'define( "WP_DEBUG", TRUE );',
            [""],
        ),
        ("laravel-debug", "# APP_DEBUG=true\nAPP_DEBUG=false", 'APP_DEBUG="true" # review', [""]),
        (
            "docker-compose",
            "  # privileged: true\n  privileged: false\n  network_mode: bridge",
            "services:\n  api:\n    privileged: true\n    network_mode: 'host'\n    volumes:\n      - /var/run/docker.sock:/run/docker.sock:ro",
            ["privileged", "host-network", "socket"],
        ),
        (
            "docker-compose",
            "    source: /tmp/docker.sock.example",
            "    source: /run/docker.sock",
            ["socket"],
        ),
        (
            "linux-accounts",
            "root:x:0:0:root:/root:/bin/sh\nsvc:x:1000:0:svc:/app:/bin/sh",
            "other:x:0:1000:Other:/home/other:/bin/sh",
            [""],
        ),
        ("linux-preload", "\n # example\n", "/usr/local/lib/example.so\n", [""]),
    ],
)
def test_file_signals_only_keep_metadata(tmp_path, name, safe, flagged, keys):
    file = tmp_path / "target"
    template = policy(name, file)
    file.write_text(safe)
    assert not evaluate(template)
    file.write_text(flagged)
    findings = evaluate(template, global_mode="enforce")
    assert {f.rule_id for f in findings} == {
        f"check.{name}" + (f".{key}" if key else "") for key in keys
    }
    for finding in findings:
        assert finding.mode == "audit" and not finding.proposed_actions
        [fact] = finding.evidence
        assert fact.content is None and fact.sha256 == hashlib.sha256(flagged.encode()).hexdigest()


@pytest.mark.parametrize(
    ("name", "harmless", "flagged"),
    [
        (
            "wordpress-backups",
            {"wp-config.php": ""},
            {"wp-config.php.bak": "", "wp-config.php~": ""},
        ),
        (
            "wordpress-uploads",
            {"2024/04/file.png": "", "x.php.jpg": ""},
            {
                "2024/04/image.PhP": "",
                "2025/test.PHaR": "",
                "index.phtml": "",
                "2023/03/x.php8": "",
            },
        ),
        (
            "laravel-public",
            {"index.php": "", "site.css": ""},
            {".env": "", ".env.old": "", "app.sqlite": "", "data.sql.gz": "", "debug.log": ""},
        ),
        (
            "ssh-server",
            {"sshd_config": "PermitRootLogin prohibit-password\n# PasswordAuthentication yes"},
            {
                "sshd_config.d/test.conf": "PasswordAuthentication yes\nPermitEmptyPasswords YES",
                "sshd_config": "PermitRootLogin yes # review",
            },
        ),
        (
            "linux-sudoers",
            {"sudoers": "# user ALL=NOPASSWD: ALL\nuser ALL=NOPASSWD: /bin/true"},
            {"sudoers.d/test": "user ALL=(ALL:ALL) NOPASSWD: ALL"},
        ),
    ],
)
def test_directory_signals(tmp_path, name, harmless, flagged):
    template = policy(name, tmp_path)
    for fixtures in (harmless, flagged):
        for relative, text in fixtures.items():
            file = tmp_path / relative
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text)
        findings = evaluate(template)
        seen = {
            str(Path(f.path).relative_to(tmp_path))
            for finding in findings
            for f in finding.evidence
        }
        assert seen == (set() if fixtures is harmless else set(flagged))


def test_wordpress_date_glob_skips_symlink_directories(tmp_path):
    outside = tmp_path / "other"
    outside.mkdir()
    (outside / "file.php").touch()
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    (uploads / "2026").symlink_to(outside)
    assert evaluate(policy("wordpress-uploads", uploads)) == []
