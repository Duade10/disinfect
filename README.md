# Disinfect

**Detect. Contain. Repair.**

Disinfect is a Linux command-line tool for responding to suspicious files. It scans
paths you choose, moves matching files into private quarantine, and can install a
replacement whose SHA-256 you trust. SQLite stores findings and a hash-chained
event history.

| Agent mode | What a configured scan can do |
| --- | --- |
| `audit` (default) | Report findings and proposed actions. Leave monitored files in place. |
| `approval` | Let an operator review and quarantine a finding by ID. |
| `enforce` | Automatically quarantine files matching a configured SHA-256. Rules can still require approval. |

Disinfect needs policies. It has no bundled malware intelligence. It does not
stop running processes, revoke open file handles, remove persistence, or determine
whether an entire host is clean. A clean scan means the selected rules found no
matches at scan time.

## Try the complete workflow

Use Linux with Python 3.12 or later and [uv](https://docs.astral.sh/uv/).
From the repository root, run the self-contained demo as an ordinary user.

```sh
uv sync --locked --extra dev
uv run python examples/demo.py
```

The demo creates a temporary directory, detects a harmless sample, quarantines
it, installs verified replacement bytes, rescans and checks the event history.
It cleans up the temporary directory on exit.

## Start with an audit

```sh
uv run disinfect init --config .disinfect/config.yaml --state-dir .disinfect/state
uv run disinfect template list
uv run disinfect template install cron --config .disinfect/config.yaml
uv run disinfect policy validate .disinfect/policies.d/local.cron.yaml
uv run disinfect scan --config .disinfect/config.yaml
uv run disinfect findings list --config .disinfect/config.yaml
uv run disinfect events list --config .disinfect/config.yaml
uv run disinfect doctor --config .disinfect/config.yaml
```

Configuration paths for SQLite and policy discovery resolve relative to the
config file. If an older relative-path initialization produced a duplicated
`.disinfect/.disinfect` directory, set `policies.directories` to `[policies.d]`.
Default system paths are `/etc/disinfect/config.yaml` and `/var/lib/disinfect`.

## Built-in policy templates

The CLI ships with 17 versioned templates. Use `template list` to see the
latest revision of each template. `template show` prints a complete YAML policy
without changing anything. `template install` writes the policy for the next
scan. All templates default to audit mode.

```sh
uv run disinfect template list --category wordpress
uv run disinfect template list --all-versions --format json
uv run disinfect template show systemd@1.0.0
uv run disinfect template show wordpress-uploads@1.0.0 --path /srv/blog/wp-content/uploads
uv run disinfect template install laravel-public --path /srv/app/public --config .disinfect/config.yaml
```

### Choose a template

| Category | Templates | What to review |
| --- | --- | --- |
| WordPress | `wordpress-uploads`, `wordpress-config`, `wordpress-backups` | PHP-like uploads in the root or year/month folders, debug mode, and copies of wp-config.php |
| Laravel | `laravel-debug`, `laravel-public` | Debug mode in .env and environment files, logs or database dumps directly under public/ |
| Docker | `docker-compose`, `docker-daemon` | Compose privileges, host networking, Docker socket mounts, and daemon.json integrity |
| SSH | `ssh-server`, `ssh-keys` | Explicit authentication settings in sshd_config and sshd_config.d/*.conf, plus authorized_keys integrity |
| Linux | `linux-accounts`, `linux-preload`, `linux-sudoers`, `cron`, `systemd` | Additional UID 0 accounts, preload entries, passwordless ALL grants, and references to temporary directories in jobs or service start commands |
| General | `file-integrity`, `upload-scripts`, `known-file` | File changes, PHP and PHTML uploads, or an unwanted digest |

### Pin a revision

A bare name selects the newest bundled revision. An exact reference such as
`systemd@1.0.0` selects only that revision. Version 1.0.0 checks `*.service`
files. Version 1.1.0 also checks `*.service.d/*.conf` and `service.d/*.conf`
[drop-ins](https://man7.org/linux/man-pages/man5/systemd.unit.5.html).
The selected version appears in `metadata.version`. Updating the CLI leaves
installed YAML untouched. To upgrade a policy, preview the new revision and
review the diff before replacing the old file.

Use `--path` for a literal absolute file or directory. Check the default target
and required inputs with `template list`. Use a unique `--id` for multiple sites
or revisions. Installation refuses duplicate IDs and existing files. With
multiple configured policy directories, export the YAML using `template show`
and place the reviewed policy in the intended directory.

For `file-integrity`, `docker-daemon` and `ssh-keys`, supply the SHA-256 of
a trusted clean file. These also report a missing file, symlink or other change
of file type. For `known-file`, supply the digest of the **unwanted** file.

```sh
uv run disinfect template install ssh-keys --config .disinfect/config.yaml \
  --path "$HOME/.ssh/authorized_keys" --id local.ssh-account --sha256 "$TRUSTED_SHA256"
```

### Understand the coverage

- Text checks flag matching lines. Review findings against the effective
  configuration. The scanner does not evaluate PHP, expand variables,
  resolve arbitrary includes, or ask running services for their settings.
  See the [WordPress debug options](https://developer.wordpress.org/advanced-administration/debug/debug-wordpress/),
  [Laravel deployment guide](https://laravel.com/docs/13.x/deployment),
  [Compose trust model](https://docs.docker.com/compose/trust-model/) and
  [OpenSSH configuration reference](https://man.openbsd.org/sshd_config).
- Choose paths that exist on your server. Most templates look for positive
  matches, so a missing directory or an absent configuration can produce zero
  findings. Only the baseline templates report a missing target.
- `wordpress-uploads` looks for PHP, PHP with a one-digit suffix, PHTML and PHAR
  extensions in the uploads root, `YYYY/`, and `YYYY/MM/`. Adjust the root for
  [custom upload layouts](https://developer.wordpress.org/reference/functions/wp_upload_dir/).
  Wildcard directory components skip symlinks. Scans do not recurse arbitrarily.
- Only `wordpress-uploads`, `upload-scripts` and `known-file` support approval.
  Each matched file's **immediate parent** must be allowed, including individual
  year/month directories. Only `known-file` supports automatic quarantine.

## Review and contain files

This example assumes a data-only upload directory at `/srv/uploads`. Adjust
the directory in both the configuration and the policy to match your installation.
Run under a dedicated account with access to the intended files. Keep configuration,
policies and state under trusted ownership, outside the upload directory.

```sh
uv tool install .
config="$HOME/.config/disinfect/config.yaml"
disinfect init --config "$config" --state-dir "$HOME/.local/state/disinfect" \
  --mode approval --allow-dir /srv/uploads
disinfect template install upload-scripts --config "$config" --path /srv/uploads --mode approval
disinfect doctor --config "$config"
disinfect scan --config "$config"
disinfect findings list --config "$config" --format json
```

The example flags unexpected PHP files. Review every path in the finding.
The approval applies to **all** files in that finding. Substitute the actual IDs
printed by the CLI for `F-...` and `Q-...`.

```sh
disinfect findings show F-... --config "$config"
disinfect quarantine apply F-... --config "$config"
disinfect quarantine list --config "$config" --format json
```

Approval re-evaluates the configured policy. A change to the policy or evidence
requires a new review. File actions require regular files with a single link.
The agent only acts on direct children of explicitly allowed directories.
Repeat `--allow-dir` for additional directories. Symlink directory components,
protected paths and cross-filesystem moves are refused.

### Turn on automatic containment

1. With the agent still in approval mode, set `UNWANTED_SHA256` to a trusted
   indicator for a specific unwanted file. Run
   `disinfect template install known-file --config "$config" --path /srv/uploads --mode enforce --sha256 "$UNWANTED_SHA256"`.
   The [repository example](examples/response/known-file.yaml) uses a harmless demo digest.
2. Validate with `disinfect policy validate PATH` and preview with
   `disinfect scan --audit --config "$config"`.
3. Set `agent.mode` to `enforce` in the existing config. Keep the allowed
   directories narrow. The following fragment allows up to five files per scan.

```yaml
agent:
  mode: enforce
containment:
  allowedDirectories: [/srv/uploads]
  maxActionsPerRun: 5
```

Run `disinfect scan --config "$config"` to enforce. The most restrictive
mode among the agent, policy defaults and rule response wins. A disabled rule
is skipped. An active response supports one detection with an absolute path
or list of paths, `type: file`, and one `file.quarantine` action from
`matched.files`. Automatic quarantine additionally requires `sha256.equals`.
Set `safety.requireApproval: true` to require review. Each rule needs a positive
`safety.maxActionsPerRun`. Automatic quarantine moves files up to the rule and
agent limits, skips files it cannot move safely, and leaves the remainder for the
next scan. The scan returns 2 while matched files remain. A manual approval that
exceeds a limit is refused before any moves. `safety.protectedPaths` accepts absolute paths and patterns.

### Repair or undo

For a confirmed incident, use a clean file and its expected digest from a
trusted release or backup. A digest only verifies that the bytes match the
value you supply. Disinfect cannot determine whether your source is safe.

```sh
disinfect repair Q-... --source /trusted/clean-file --sha256 "$TRUSTED_SHA256" --config "$config"
disinfect scan --config "$config"
```

Repair writes a new file owned by the agent with mode `0600`. Review application
ownership and permissions before returning it to service. The suspect file
stays in quarantine. If removing the file was sufficient, just rescan.

For a **false positive**, correct the rule first so the next scan will allow the
file, then run `disinfect quarantine restore Q-... --config "$config"` to return
the original file. Both operations require active mode and an allowed directory.
Neither overwrites a replacement at the original path.

### Operational limits

- The quarantine directory is `quarantine/` beside the database, owned by the
  agent with mode `0700`. The database must be an owner-only regular file with
  a single link. Use a private state directory owned by the agent on the same filesystem
  as the monitored files. Quarantine uses Linux
  [renameat2 with RENAME_NOREPLACE](https://man7.org/linux/man-pages/man2/rename.2.html).
  It preserves the original file and permissions. Never execute isolated files.
- Findings stay open until a successful follow-up scan confirms the match is gone.
  Repeated matches update or reopen findings. `scan --policy PATH` is always
  audit-only and reconciles just the selected policies. `--audit` and explicit
  policy scans still write scan history.
- A file or directory that cannot be inspected does not stop the scan. Other files
  and policies are still evaluated and contained. The scan returns 2, lists each
  error, records `scan.incomplete`, and keeps earlier findings on those paths open.
- `scan` returns **0** for no matches, **1** for findings (including successful
  containment), and **2** for errors. Add `--format json` for findings, transitions,
  completed quarantine IDs and response errors. Moves are per file. If a later
  operation fails, review `quarantine list` and `events list --format json`.
- `doctor` checks policies, the event chain and unfinished operations. A crash
  between a filesystem move and SQLite commit can leave a pending record.
  Inspect the original path, vault entry and event history before intervening.
  The local event chain cannot protect against someone rewriting the entire database.
- Detection supports `file` and `file.hash`, `all` or `any`, existence, type,
  numeric owner, group, mode, size, SHA-256 equality or inequality, and
  `content.regex`. Globs include hidden names and expand one component at a
  time with a 100,000-path limit. Content checks read at most 1 MiB of text and
  omit the text from evidence. Larger files, non-UTF-8 names and paths past the
  limit are reported as errors.

## Schedule scans

The example user timer runs a minute after the user manager starts and five
minutes after each scan finishes. It uses `~/.local/bin/disinfect` and
`~/.config/disinfect/config.yaml`. Check both paths and test a scan manually
before enabling it. The user manager must remain running for unattended scans.

```sh
mkdir -p ~/.config/systemd/user
cp examples/systemd/disinfect.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now disinfect.timer
systemctl --user list-timers disinfect.timer
journalctl --user -u disinfect.service
```

Stop future scans with `systemctl --user disable --now disinfect.timer`.

## Development

```sh
uv sync --locked --extra dev
uv run pytest
uv run ruff check
uv run ruff format --check
uv build
```
