"""Bundled policy definitions. Keep published revisions available for exact pins."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .models import Severity


@dataclass(frozen=True)
class Check:
    # Empty files means --path names the file itself. Otherwise it names a directory.
    files: tuple[str, ...] = ()
    pattern: str | None = None
    key: str = ""
    title: str = ""
    severity: Severity | None = None


@dataclass(frozen=True)
class Template:
    name: str
    category: str
    description: str
    path: str
    checks: tuple[Check, ...] = (Check(),)
    version: str = "1.0.0"
    modes: tuple[str, ...] = ("audit",)
    digest: Literal["trusted baseline", "unwanted file"] | None = None

    @property
    def ref(self) -> str:
        return f"{self.name}@{self.version}"

    @property
    def path_kind(self) -> str:
        return "directory" if self.checks[0].files else "file"


_TEMP = r"/(?:var/tmp|tmp|dev/shm)/"
_START = r"(?m)^[ \t]*ExecStart(?:Pre|Post)?[ \t]*=.*" + _TEMP
_PHP = ("*.[pP][hH][pP]", "*.[pP][hH][tT][mM][lL]")
_WP_EXTENSIONS = (*_PHP, "*.[pP][hH][pP][0-9]", "*.[pP][hH][aA][rR]")
_YEAR = "[0-9]" * 4
_MONTH = "[0-9]" * 2
_SSH_FILES = ("sshd_config", "sshd_config.d/*.conf")
_YES = r"[ \t]+yes[ \t]*(?:#.*)?\r?$"

REVISIONS = (
    Template(
        "file-integrity",
        "general",
        "Report a changed, missing or replaced application file.",
        "/srv/app/config.yaml",
        digest="trusted baseline",
    ),
    Template(
        "known-file",
        "general",
        "Match an unwanted file by SHA-256 in one directory.",
        "/srv/uploads",
        (Check(("*",)),),
        modes=("audit", "approval", "enforce"),
        digest="unwanted file",
    ),
    Template(
        "upload-scripts",
        "general",
        "Review PHP and PHTML files in a data-only directory.",
        "/srv/uploads",
        (Check(_PHP),),
        modes=("audit", "approval"),
    ),
    Template(
        "wordpress-uploads",
        "wordpress",
        "Review PHP-like files in WordPress uploads.",
        "/var/www/html/wp-content/uploads",
        (
            Check(
                tuple(
                    prefix + mask
                    for prefix in ("", f"{_YEAR}/", f"{_YEAR}/{_MONTH}/")
                    for mask in _WP_EXTENSIONS
                )
            ),
        ),
        modes=("audit", "approval"),
    ),
    Template(
        "wordpress-config",
        "wordpress",
        "Review WordPress debug settings.",
        "/var/www/html/wp-config.php",
        (
            Check(
                pattern=r"""(?im)^[ \t]*define[ \t]*\([ \t]*['"]WP_DEBUG['"][ \t]*,[ \t]*(?:true|1)[ \t]*\)"""
            ),
        ),
    ),
    Template(
        "wordpress-backups",
        "wordpress",
        "Review backup copies of wp-config.php in the site root.",
        "/var/www/html",
        (
            Check(
                (
                    "wp-config.php~",
                    "wp-config.php.bak",
                    "wp-config.php.old",
                    "wp-config.php.save",
                    "wp-config.php.orig",
                    "wp-config.php.txt",
                    "wp-config.bak",
                )
            ),
        ),
    ),
    Template(
        "laravel-debug",
        "laravel",
        "Review Laravel debug mode in the environment file.",
        "/var/www/laravel/.env",
        (
            Check(
                pattern=r"""(?im)^[ \t]*(?:export[ \t]+)?APP_DEBUG[ \t]*=[ \t]*(?:true|1|"true"|'true'|"1"|'1')[ \t]*(?:#.*)?\r?$"""
            ),
        ),
    ),
    Template(
        "laravel-public",
        "laravel",
        "Review sensitive files under the public web root.",
        "/var/www/laravel/public",
        (
            Check(
                (".env", ".env.*", ".env~"), key="env", title="Environment file in public directory"
            ),
            Check(
                ("*.sql", "*.sql.gz", "*.sqlite", "*.sqlite3"),
                key="database",
                title="Database file or dump in public directory",
            ),
            Check(("*.log",), key="log", title="Log file in public directory", severity="medium"),
        ),
    ),
    Template(
        "docker-compose",
        "docker",
        "Review privileged settings in a Compose file.",
        "/srv/app/compose.yaml",
        (
            Check(
                pattern=r"""(?im)^[ \t]*privileged[ \t]*:[ \t]*(?:true|yes|on)[ \t]*(?:#.*)?\r?$""",
                key="privileged",
                title="Privileged mode requested",
            ),
            Check(
                pattern=r"""(?im)^[ \t]*network_mode[ \t]*:[ \t]*(?:host|"host"|'host')[ \t]*(?:#.*)?\r?$""",
                key="host-network",
                title="Host networking requested",
                severity="medium",
            ),
            Check(
                pattern=r"""(?m)^[ \t]*(?:-[ \t]*|source:[ \t]*)["']?/(?:var/)?run/docker\.sock(?=[:\s"'#]|$)""",
                key="socket",
                title="Docker socket referenced as a mount source",
            ),
        ),
    ),
    Template(
        "docker-daemon",
        "docker",
        "Check Docker daemon.json against a reviewed baseline.",
        "/etc/docker/daemon.json",
        digest="trusted baseline",
    ),
    Template(
        "ssh-keys",
        "ssh",
        "Check an authorized_keys file against a reviewed baseline.",
        "/root/.ssh/authorized_keys",
        digest="trusted baseline",
    ),
    Template(
        "ssh-server",
        "ssh",
        "Review explicit SSH authentication settings.",
        "/etc/ssh",
        (
            Check(
                _SSH_FILES, r"(?im)^[ \t]*PermitRootLogin" + _YES, "root", "Root login set to yes"
            ),
            Check(
                _SSH_FILES,
                r"(?im)^[ \t]*PermitEmptyPasswords" + _YES,
                "empty-passwords",
                "Empty passwords explicitly permitted",
            ),
            Check(
                _SSH_FILES,
                r"(?im)^[ \t]*PasswordAuthentication" + _YES,
                "passwords",
                "Password authentication enabled",
                severity="medium",
            ),
        ),
    ),
    Template(
        "cron",
        "linux",
        "Review cron entries that reference temporary directories.",
        "/etc/cron.d",
        (Check(("*",), r"(?m)^[ \t]*[^#\s].*" + _TEMP),),
    ),
    Template(
        "systemd",
        "linux",
        "Review service start commands that reference temporary directories.",
        "/etc/systemd/system",
        (Check(("*.service",), _START),),
    ),
    Template(
        "systemd",
        "linux",
        "Review service and drop-in start commands using temporary directories.",
        "/etc/systemd/system",
        (Check(("*.service", "*.service.d/*.conf", "service.d/*.conf"), _START),),
        version="1.1.0",
    ),
    Template(
        "linux-accounts",
        "linux",
        "Review account names other than root with UID zero.",
        "/etc/passwd",
        (Check(pattern=r"(?m)^(?!root:)[^:#\r\n]+:[^:\r\n]*:0+:", severity="critical"),),
    ),
    Template(
        "linux-preload",
        "linux",
        "Review entries in the system-wide library preload file.",
        "/etc/ld.so.preload",
        (Check(pattern=r"(?m)^[ \t]*[^#\s]"),),
    ),
    Template(
        "linux-sudoers",
        "linux",
        "Review unrestricted passwordless sudo entries.",
        "/etc",
        (
            Check(
                ("sudoers", "sudoers.d/*"),
                r"(?im)^[ \t]*[^#\s][^#\r\n]*\bNOPASSWD[ \t]*:[ \t]*ALL(?:[ \t,#]|\r?$)",
            ),
        ),
    ),
)
