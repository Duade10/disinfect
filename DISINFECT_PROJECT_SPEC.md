# Disinfect

> Policy-driven Linux incident containment. Detect. Contain. Repair.

Disinfect is an open-source Linux security agent that continuously detects malicious persistence and unauthorized system drift, contains affected artifacts, and restores approved state using explicit, auditable policies.

It is not a general-purpose antivirus and does not promise to identify every malicious file. Disinfect focuses on a narrower operational problem: attackers and unwanted software repeatedly recreating cron jobs, systemd units, SSH keys, startup scripts, users, binaries, or other persistence mechanisms after an administrator removes them.

Disinfect treats this as a state-reconciliation problem. Operators declare what must be absent, what must remain unchanged, and what response is safe. The agent observes the host, evaluates stackable policies, records evidence, and—when authorized—restores the machine toward its approved state.

---

## Status

Disinfect is a proposed open-source project. This document is both its product requirements document and its initial repository README.

The MVP should be conservative by default:

- Linux only.
- Local, deterministic policy evaluation.
- Audit mode before enforcement.
- Explicit opt-in for destructive or disruptive actions.
- Complete event records and reversible quarantine wherever possible.

## Vision

Make containment of known Linux persistence techniques as understandable and repeatable as applying configuration management.

Disinfect should give a solo administrator, incident responder, hosting provider, or platform team a small, inspectable tool that can answer:

1. What changed?
2. Which policy considers it unsafe?
3. What evidence supports that conclusion?
4. What did the agent do?
5. How can the action be reversed?

The long-term vision is an ecosystem of reusable, signed containment policies backed by a dependable local engine and optional fleet-management services.

## Problem statement

Cleaning a compromised Linux host is often treated as a sequence of one-off shell commands. An operator removes a suspicious process, file, service, key, or scheduled task, only to have another persistence mechanism recreate it minutes later. Traditional malware scanners may miss bespoke scripts. EDR products may be inaccessible, opaque, or oversized for small deployments. Configuration-management systems can restore desired state, but are not usually designed to preserve forensic context, quarantine artifacts, or express security-specific detection and response.

Operators need a tool that can encode incident knowledge once and enforce it repeatedly:

```text
observe host state
       ↓
evaluate explicit policies
       ↓
record evidence and decision
       ↓
alert, contain, or repair within a safety envelope
       ↓
verify resulting state
```

## Goals

- Detect known malicious or unauthorized persistence on Linux hosts.
- Continuously reconcile security-sensitive resources against approved state.
- Express detection and response in readable, versioned YAML policies.
- Compose multiple policies without hiding conflicts or precedence.
- Support audit, prompt/approval, and enforce modes.
- Quarantine artifacts with metadata sufficient for restoration and investigation.
- Produce tamper-evident, machine-readable event records.
- Run as a least-privilege systemd service with narrowly scoped capabilities.
- Remain useful without a cloud account or network connection.
- Build a trusted community ecosystem for reusable policy templates.

## Non-goals

- Replacing a full antivirus engine, EDR, SIEM, IDS/IPS, or forensic suite.
- Proving that a compromised machine is clean.
- Automatically remediating unknown threats with unrestricted shell access.
- Performing memory forensics, packet inspection, or vulnerability scanning in the MVP.
- Replacing immutable infrastructure or the recommended rebuild-and-rotate response after confirmed compromise.
- Silently modifying production systems without an explicit operator policy.
- Serving as a general configuration-management platform.
- Supporting arbitrary executable code inside community templates.

## Design principles

1. **Evidence before action.** Every response links to observed facts and a policy decision.
2. **Safe by default.** New policies begin in audit mode; high-impact actions require explicit authorization.
3. **Deterministic core.** The same facts, policy set, and engine version should produce the same decision.
4. **Reversible where possible.** Prefer quarantine, disablement, and atomic replacement over deletion.
5. **Small policy language.** Templates declare intent; they do not embed arbitrary shell scripts.
6. **Local-first operation.** Detection and response continue when external services are unavailable.
7. **Inspectable internals.** Policies, events, state, and precedence must be understandable to an operator.
8. **Assume host compromise.** Never overstate assurance from an agent running on the potentially compromised host.

## Threat model

Disinfect is intended to handle known persistence and drift patterns such as:

- Unauthorized cron entries or systemd timers.
- Unexpected systemd services, unit overrides, or modified unit files.
- Injected SSH authorized keys.
- Modified shell startup files or system-wide profile scripts.
- Unexpected users, groups, sudoers entries, or authentication configuration.
- Known malicious binaries, scripts, paths, hashes, or process command lines.
- Persistence through `/etc/rc.local`, init scripts, dynamic linker configuration, or selected package hooks.
- Repeated recreation of an artifact after initial removal.

The agent may be impaired by an attacker with root privileges. Root can modify the kernel, falsify observations, stop the service, alter its files, or erase local records. Disinfect therefore improves containment and visibility but cannot establish trust in a fully compromised host. High-assurance deployments should forward events off-host, protect policy distribution, use secure boot and integrity controls where available, rotate credentials, and rebuild confirmed-compromised systems from trusted images.

## Architecture

```text
                     ┌──────────────────────────┐
                     │ CLI / local admin API    │
                     └────────────┬─────────────┘
                                  │ Unix socket
┌──────────────┐       ┌──────────▼───────────┐       ┌────────────────┐
│ Policy files │──────▶│ Policy compiler      │──────▶│ Compiled plan  │
└──────────────┘       └──────────────────────┘       └───────┬────────┘
                                                               │
┌──────────────┐       ┌──────────────────────┐                 │
│ Watchers     │──────▶│ Observation/facts    │◀────────────────┘
│ + scanners   │       │ normalized snapshot  │
└──────────────┘       └──────────┬───────────┘
                                  │
                       ┌──────────▼───────────┐
                       │ Evaluation engine    │
                       └──────────┬───────────┘
                                  │ decision
                 ┌────────────────┼────────────────┐
                 │                │                │
        ┌────────▼──────┐ ┌───────▼────────┐ ┌────▼───────────┐
        │ Event journal │ │ Action executor │ │ Notifications  │
        └───────────────┘ └───────┬────────┘ └────────────────┘
                                  │
                         ┌────────▼────────┐
                         │ Quarantine +    │
                         │ verification    │
                         └─────────────────┘
```

### Core components

- **Agent:** Long-running coordinator responsible for scheduling, watching, evaluation, execution, and health reporting.
- **Collectors:** Read-only modules that convert host state into normalized facts.
- **Policy compiler:** Validates schemas, resolves imports and overlays, calculates precedence, identifies conflicts, and produces an immutable evaluation plan.
- **Policy engine:** Matches facts against compiled rules and emits deterministic findings and proposed actions.
- **Action executor:** Applies only typed, authorized actions and verifies postconditions.
- **Quarantine store:** Holds artifacts and restoration metadata with strict permissions and retention controls.
- **Event journal:** Append-oriented record of observations, decisions, actions, errors, and verification results.
- **Notifier:** Sends filtered event summaries to configured local or remote destinations.
- **CLI:** Manages configuration, templates, scans, findings, approvals, quarantine, and diagnostics through a local Unix socket or offline file operations.

### Suggested implementation

The first implementation can use Python 3.12+ for rapid development and accessible policy/collector contributions, with Pydantic or equivalent strict validation, `ruamel.yaml` for round-trip-aware YAML tooling, SQLite for local state, and inotify plus periodic scans for observation. Privileged action code should remain small, typed, and isolated. Performance- or assurance-sensitive components may later move to Rust without changing the policy format.

## systemd-based execution model

Disinfect installs as a system service and optional timer/path units:

- `disinfect.service` — long-running agent for event-driven monitoring and local API access.
- `disinfect-scan.service` — oneshot full reconciliation scan.
- `disinfect-scan.timer` — periodic fallback scan, with randomized delay.
- Optional narrowly scoped `.path` units — wake the scanner for sensitive paths where in-process watchers are unsuitable.

Illustrative service hardening:

```ini
[Unit]
Description=Disinfect Linux containment agent
After=local-fs.target
ConditionPathExists=/etc/disinfect/config.yaml

[Service]
Type=notify
ExecStart=/usr/bin/disinfect agent run
User=disinfect
Group=disinfect
RuntimeDirectory=disinfect
StateDirectory=disinfect
LogsDirectory=disinfect
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=read-only
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=
SystemCallArchitectures=native
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

Some observations and repairs require privileges that conflict with a single heavily sandboxed service. The preferred design is privilege separation:

- The main agent runs as the unprivileged `disinfect` user.
- Read access is granted only to required resources through groups, ACLs, or carefully scoped helper operations.
- A minimal root executor accepts a fixed action protocol over a protected Unix socket.
- The executor revalidates paths, policy authorization, preconditions, and action limits; it never accepts arbitrary commands.
- Packaging generates the exact systemd restrictions needed for enabled capabilities, and `disinfect doctor` reports deviations.

Event-driven monitoring reduces detection latency, but it is never the sole source of truth. Periodic full scans catch missed events, watcher failures, offline modifications, and resources that cannot be reliably watched.

## CLI

```text
disinfect init
disinfect agent status
disinfect doctor

disinfect scan [--policy ID] [--format table|json|sarif]
disinfect findings list [--severity high] [--status open]
disinfect findings show FINDING_ID
disinfect events tail [--follow]

disinfect policy validate PATH
disinfect policy test PATH --fixture FIXTURE
disinfect policy explain POLICY_ID
disinfect policy enable NAME[@VERSION]
disinfect policy disable NAME
disinfect policy list
disinfect policy lock

disinfect plan
disinfect apply [--finding ID] [--dry-run]
disinfect approve APPROVAL_ID

disinfect quarantine list
disinfect quarantine inspect ITEM_ID
disinfect quarantine restore ITEM_ID [--target PATH]
disinfect quarantine purge --older-than 30d

disinfect template search QUERY
disinfect template install PUBLISHER/NAME[@VERSION]
disinfect template verify PUBLISHER/NAME
disinfect template update [NAME]
```

Example session:

```console
$ sudo disinfect scan
SCAN 01JDX...  policies=14  observations=2,481

HIGH  ssh.authorized_keys/unapproved-key
      /root/.ssh/authorized_keys contains an unapproved key
      proposed: quarantine-entry, restore-file

MED   systemd.unit/unapproved-service
      cryptoupdate.service is enabled and running
      proposed: stop-unit, disable-unit, quarantine-file

2 findings; no changes made (mode: audit)

$ sudo disinfect plan
Plan 01JDY...: 5 typed actions, 2 verification checks

$ sudo disinfect apply --finding F-01JDX...
Approval required: high-impact restoration of /root/.ssh/authorized_keys
$ sudo disinfect approve A-01JDY...
Applied 2 actions; postconditions satisfied; rollback token Q-01JDY...
```

All mutating commands support `--dry-run` where meaningful. Structured output must be stable enough for automation.

## Policy engine

The policy engine evaluates normalized host facts, not ad hoc command output. A policy contains metadata, selectors, detection rules, responses, verification conditions, and safety constraints.

Evaluation phases:

1. Load trusted sources and the lockfile.
2. Validate syntax and schema version.
3. Resolve dependencies, imports, profiles, and local overlays.
4. Reject unresolved conflicts and incompatible engine requirements.
5. Build a deterministic compiled plan.
6. Collect the facts required by the plan.
7. Evaluate rules and deduplicate equivalent findings.
8. Calculate severity, confidence, and effective operating mode.
9. Produce an action plan without mutating the host.
10. Authorize, execute, journal, and verify approved actions.

Policies must not run arbitrary shell, Python, or JavaScript. New behavior enters the engine as a reviewed primitive with a strict input schema and a dedicated implementation.

## Stackable template system

Templates are reusable policy packages. Operators can layer them to model increasingly specific intent:

```text
upstream baseline
  └── distribution profile
       └── workload profile
            └── organization policy
                 └── host-local exceptions
```

### Composition rules

- Every rule has a globally stable ID.
- Later, higher-priority layers may narrow selectors, change mode, tune severity, add allowlist entries, or disable a rule with a documented reason.
- A layer cannot silently replace a detector or broaden a destructive response. Such changes require an explicit `replace` declaration and validation warning.
- Allowlist entries are scoped to a rule and resource identity; global path globs are discouraged.
- Conflicting desired states fail compilation unless precedence is explicit.
- Response actions from matching rules are deduplicated and ordered by dependency.
- The engine records the full provenance chain for every effective field.
- Installed versions and content digests are pinned in `policy.lock`.

### Package layout

```text
linux-cryptominer-persistence/
├── template.yaml
├── policies/
│   ├── systemd.yaml
│   ├── cron.yaml
│   └── ssh.yaml
├── fixtures/
│   ├── clean/
│   └── compromised/
├── tests/
│   └── cases.yaml
├── README.md
├── LICENSE
└── SIGNATURE
```

## Template schema

Initial conceptual schema:

```yaml
apiVersion: disinfect.dev/v1alpha1
kind: PolicyTemplate

metadata:
  id: community.linux.cryptominer-persistence
  name: Linux cryptominer persistence containment
  version: 0.1.0
  description: Detects selected persistence patterns used by cryptominer campaigns.
  authors:
    - name: Disinfect Community
  license: Apache-2.0
  source: https://example.invalid/disinfect/templates
  tags: [linux, persistence, cryptominer]

compatibility:
  engine: ">=0.1.0 <0.2.0"
  platforms:
    - os: linux
      distributions: [debian, ubuntu, rhel, fedora, alpine]
      architectures: [amd64, arm64]

defaults:
  mode: audit
  severity: high
  onError: alert

parameters:
  approvedKeys:
    type: array
    items: { type: string }
    default: []

imports:
  - template: community.linux.persistence-baseline
    version: "^1.2.0"

rules:
  - id: systemd.unapproved-cryptominer-service
    title: Unapproved cryptominer-like systemd service
    enabled: true
    severity: critical
    confidence: high
    selectors:
      all:
        - platform.os: linux
    detect:
      any:
        - primitive: systemd.unit
          where:
            enabled: true
            exec.regex: "(?i)(xmrig|stratum\\+tcp|kinsing)"
        - primitive: file.hash
          where:
            paths: ["/usr/local/bin/*", "/tmp/*", "/var/tmp/*"]
            sha256.in: ["REPLACE_WITH_CURATED_HASH"]
    response:
      mode: approval
      actions:
        - type: process.stop
          from: matched.processes
        - type: systemd.stop
          from: matched.units
        - type: systemd.disable
          from: matched.units
        - type: file.quarantine
          from: matched.files
    verify:
      all:
        - primitive: systemd.unit
          where:
            matched.enabled: false
            matched.active: false
        - primitive: process
          where:
            matched.count: 0
    safety:
      maxActionsPerRun: 8
      protectedPaths: ["/bin", "/sbin", "/usr/bin", "/usr/sbin"]
      requireApprovalIf:
        - target.owner: root
        - target.packageManaged: true
      rollback: required
```

The published JSON Schema is the normative definition. Unknown keys should fail validation by default, preventing misspellings from silently weakening protection.

## Detection primitives

The MVP should prioritize a compact set of high-value primitives:

| Primitive | Observes | Example conditions |
|---|---|---|
| `file` | Path metadata and content properties | exists, type, owner, mode, size, regex, changed |
| `file.hash` | Cryptographic digest | SHA-256 equals/in approved set |
| `directory.entry` | Directory membership | unexpected child, glob match |
| `process` | Running processes | executable, argv regex, UID, parent, deleted executable |
| `systemd.unit` | Units and overrides | exists, enabled, active, ExecStart, fragment path |
| `cron.entry` | User/system cron and periodic jobs | schedule, command regex, owner, source |
| `ssh.authorized_key` | Authorized key entries | fingerprint, options, principal, account |
| `user` / `group` | Local identities | unexpected ID, shell, membership, locked state |
| `sudoers.rule` | Sudo authorization | principal, command, NOPASSWD, source |
| `socket.listen` | Listening sockets | address, port, protocol, owning process |
| `package.file` | Package ownership/integrity | unmanaged, package mismatch, modified |
| `symlink` | Link target | unexpected or escaping target |

Later primitives may cover kernel modules, PAM, dynamic linker configuration, containers, eBPF-based event streams, package-manager hooks, web shells, cloud-init, and selected application-specific persistence.

Collectors normalize facts and preserve evidence origin, timestamp, collector version, errors, and freshness. A missing observation is not equivalent to a negative match.

## Response actions

Actions are typed operations with preconditions, authorization class, expected side effects, rollback behavior, and postconditions.

### Initial actions

- `alert.emit`
- `process.stop` and `process.kill`
- `systemd.stop`, `systemd.disable`, and `systemd.mask`
- `file.quarantine`
- `file.restore` from an approved snapshot or inline managed content
- `file.permissions.set`
- `cron.entry.remove`
- `ssh.key.remove`
- `user.lock`
- `network.isolate` through an explicit, separately enabled backend

### Action ordering

A typical containment transaction is:

1. Revalidate that the observed artifact has not changed since planning.
2. Capture metadata and evidence.
3. Stop the responsible process or service.
4. Disable its restart path.
5. Quarantine the artifact atomically when possible.
6. Restore approved state.
7. Reload the affected subsystem only when required.
8. Re-scan postconditions.
9. Commit the transaction record or report partial failure with rollback options.

The executor uses resource locks and idempotency keys to prevent concurrent or repeated actions from racing.

## Safety model

Disinfect can make high-impact system changes, so safety is a product feature rather than an implementation detail.

### Operating modes

- **Audit:** Detect, journal, and notify. Never mutate host state.
- **Approval:** Prepare an immutable action plan and wait for a local or configured remote approval.
- **Enforce:** Execute pre-authorized action classes within declared limits.
- **Disabled:** Load policy metadata but do not evaluate the rule.

The effective mode is the most restrictive mode imposed by global configuration, template defaults, rule configuration, resource class, and runtime circuit breakers.

### Guardrails

- Default all newly installed policies to audit mode.
- Require explicit enablement of action classes.
- Maintain protected paths, units, users, processes, and package resources.
- Resolve and validate canonical paths; reject traversal, device files, mount-boundary surprises, and unsafe symlink targets.
- Use compare-before-write checks based on inode, metadata, and digest.
- Cap actions per rule and per run.
- Halt enforcement after repeated failures, event-journal failure, low disk space, stale policy state, or loss of required quarantine storage.
- Never follow a detector error with a destructive response.
- Require approval for host isolation, account lockout, package-managed critical files, root authentication material, and boot-critical resources.
- Validate postconditions and surface partial success prominently.
- Provide a global kill switch and an emergency `audit-only` override.
- Prevent policy updates from automatically expanding granted action privileges.

### Rollback

Every reversible action produces a rollback record. If an action cannot be reversed, the policy must declare this and the engine must require a higher authorization class. Rollback is itself validated and journaled; it is not guaranteed when external state has changed.

## Configuration

Default paths follow Linux conventions:

```text
/etc/disinfect/config.yaml              Main configuration
/etc/disinfect/policies.d/              Local policies and overlays
/var/lib/disinfect/                     State database and installed templates
/var/lib/disinfect/quarantine/          Quarantined artifacts
/var/log/disinfect/                     Optional file logs
/run/disinfect/disinfect.sock           Local control socket
```

Example configuration:

```yaml
apiVersion: disinfect.dev/v1alpha1
kind: AgentConfiguration

agent:
  mode: audit
  scanInterval: 15m
  fullScanInterval: 6h
  maxConcurrentCollectors: 4
  socket: /run/disinfect/disinfect.sock

policies:
  directories:
    - /etc/disinfect/policies.d
  lockfile: /var/lib/disinfect/policy.lock
  requireSignatures: true
  trustedPublishers:
    - fingerprint: "SHA256:REPLACE_ME"

actions:
  enabled:
    - alert.emit
    - process.stop
    - systemd.stop
    - systemd.disable
    - file.quarantine
  requireApproval:
    - systemd.mask
    - file.restore
    - user.lock
    - network.isolate
  maxPerRun: 20

quarantine:
  directory: /var/lib/disinfect/quarantine
  retention: 30d
  maxBytes: 5GiB
  encrypt: false

events:
  backend: sqlite
  retain: 90d
  mirrorToJournald: true
  hashChain: true

notifications:
  - type: webhook
    urlFromFile: /etc/disinfect/secrets/incident-webhook
    minimumSeverity: high
    batchWindow: 30s
```

Secrets must be referenced from root-readable files or an external credential mechanism, not embedded in policy templates.

## Quarantine

Quarantine preserves suspicious artifacts without leaving them executable in their original location.

Each item stores:

- A generated quarantine ID.
- Original canonical path and filesystem identity.
- Content digest and size.
- Owner, group, mode, timestamps, ACLs, extended attributes, and SELinux context where supported.
- Captured bytes or a documented reason bytes were not captured.
- Triggering finding, policy, rule, and action IDs.
- Collection time, agent version, and host identity.
- Restoration eligibility and expiry.

Artifact bytes live under a non-executable, root-controlled store and are addressed by digest. Metadata is authenticated against the event journal. Restoration never overwrites a changed destination without explicit confirmation. Retention enforcement must preserve items under investigation holds and refuse new enforce actions if required quarantine capacity is unavailable.

Quarantine is not a safe-analysis sandbox. Operators should not execute artifacts directly from it.

## Event logging

Disinfect emits structured events for:

- Agent lifecycle and health.
- Policy load, validation, compilation, conflict, and update.
- Collector success, failure, duration, and freshness.
- Findings opened, updated, suppressed, resolved, or reopened.
- Plans created, approved, rejected, expired, or invalidated.
- Actions started, succeeded, failed, rolled back, or partially applied.
- Quarantine creation, inspection, restoration, expiry, and purge.
- Notification delivery and failure.
- Administrative configuration changes.

Example event:

```json
{
  "schema_version": "1.0",
  "event_id": "01JDY4M2YVQ7...",
  "time": "2026-08-04T12:00:00Z",
  "host_id": "host_8f3c...",
  "type": "action.succeeded",
  "severity": "high",
  "finding_id": "F-01JDX...",
  "policy": {
    "id": "community.linux.cryptominer-persistence",
    "version": "0.1.0",
    "digest": "sha256:..."
  },
  "rule_id": "systemd.unapproved-cryptominer-service",
  "action": {
    "id": "A-01JDY...",
    "type": "systemd.disable",
    "target": "cryptoupdate.service",
    "result": "succeeded"
  },
  "previous_event_hash": "sha256:...",
  "event_hash": "sha256:..."
}
```

The local journal is append-oriented and optionally hash-chained to make deletion or modification detectable, not impossible. Off-host export provides stronger resilience. Logs redact configured secrets and sensitive content while retaining fingerprints and references.

## Notifications

Initial notification targets:

- journald/syslog.
- Generic signed webhook.
- Email through a local relay.
- JSON file or stdout for integration.

Later integrations may include Slack, Teams, PagerDuty, SIEM/CEF, OpenTelemetry, and fleet dashboards.

Notifications support minimum severity, event filters, deduplication, batching, retry with backoff, delivery health, and rate limits. Network delivery failures never block local containment unless a policy explicitly requires remote approval.

## Rule lifecycle

```text
draft → validate → test → sign → publish → install → audit → approve → enforce
                                                    ↓
                                 deprecate → disable → remove
```

1. **Draft:** Author creates a rule and fixtures.
2. **Validate:** Schema, compatibility, conflicts, and safety constraints are checked.
3. **Test:** Clean fixtures must remain clean; compromised fixtures must produce expected findings and plans.
4. **Review and sign:** Maintainers review provenance and sign immutable package contents.
5. **Publish:** Registry indexes metadata and digest.
6. **Install:** Client verifies signature, pins version/digest, and defaults to audit.
7. **Observe:** Operator measures false positives and environmental compatibility.
8. **Promote:** Specific rules/actions move to approval or enforce mode.
9. **Update:** Semantic versions and changelogs describe detection and response changes separately.
10. **Deprecate/revoke:** Unsafe or obsolete releases remain identifiable; urgent revocations warn or disable enforcement according to local policy.

Policy state should distinguish `finding`, `exception`, `suppression`, and `accepted risk`. Exceptions require an owner, reason, scope, and optional expiry.

## Template marketplace and community

The community registry should be an index of immutable, content-addressed packages rather than a source of executable plugins.

### Trust tiers

- **Official:** Maintained and signed by the Disinfect project.
- **Verified publisher:** Identity and signing key verified; content remains publisher-owned.
- **Community:** Open submission with automated checks and visible provenance.
- **Local:** Organization or host policies not published publicly.

### Registry requirements

- Package signatures and digest verification.
- Transparent version history, ownership, license, engine compatibility, changelog, and deprecation state.
- Static analysis rejecting arbitrary code and unsafe constructs.
- Test fixtures and claimed distribution coverage.
- Reproducible package archives.
- Security reporting and emergency revocation process.
- Download counts and quality signals that cannot substitute for review.
- Local mirrors and offline installation.

The CLI presents policy diffs before updates, highlighting new detectors, broader selectors, response changes, and additional privileges. Updates never auto-promote a rule from audit to enforce.

## Example policies

### Remove an unapproved SSH key while preserving the file

```yaml
apiVersion: disinfect.dev/v1alpha1
kind: PolicyTemplate
metadata:
  id: local.ssh.root-approved-keys
  name: Approved root SSH keys
  version: 1.0.0

defaults:
  mode: audit
  severity: critical

parameters:
  approvedFingerprints:
    type: array
    items: { type: string }

rules:
  - id: ssh.root.unapproved-key
    title: Root account contains an unapproved SSH key
    detect:
      all:
        - primitive: ssh.authorized_key
          where:
            account: root
            fingerprint.notIn: "${approvedFingerprints}"
    response:
      mode: approval
      actions:
        - type: ssh.key.remove
          from: matched.keys
    verify:
      all:
        - primitive: ssh.authorized_key
          where:
            account: root
            unapproved.count: 0
    safety:
      rollback: required
      maxActionsPerRun: 2
```

### Detect and quarantine a recurring cron payload

```yaml
apiVersion: disinfect.dev/v1alpha1
kind: PolicyTemplate
metadata:
  id: local.cron.downloader-persistence
  name: Cron downloader persistence
  version: 1.1.0

defaults:
  mode: audit
  severity: high

rules:
  - id: cron.remote-shell-downloader
    title: Cron entry downloads and executes a remote payload
    detect:
      any:
        - primitive: cron.entry
          where:
            command.regex: "(?i)(curl|wget).{0,200}(sh|bash|/tmp/)"
    response:
      mode: approval
      actions:
        - type: cron.entry.remove
          from: matched.entries
        - type: file.quarantine
          from: matched.localPayloads
    verify:
      all:
        - primitive: cron.entry
          where:
            matched.count: 0
    safety:
      maxActionsPerRun: 4
      rollback: required
```

### Restore a managed systemd unit

```yaml
apiVersion: disinfect.dev/v1alpha1
kind: PolicyTemplate
metadata:
  id: local.systemd.sshd-integrity
  name: SSH service integrity
  version: 1.0.0

rules:
  - id: systemd.sshd.unit-drift
    title: SSH unit differs from approved content
    severity: high
    detect:
      any:
        - primitive: file.hash
          where:
            path: /etc/systemd/system/ssh.service.d/10-hardening.conf
            sha256.notEquals: "APPROVED_SHA256"
    response:
      mode: approval
      actions:
        - type: file.quarantine
          from: matched.files
        - type: file.restore
          target: /etc/systemd/system/ssh.service.d/10-hardening.conf
          contentRef: local://approved/10-hardening.conf
    verify:
      all:
        - primitive: file.hash
          where:
            path: /etc/systemd/system/ssh.service.d/10-hardening.conf
            sha256.equals: "APPROVED_SHA256"
    safety:
      rollback: required
      requireApproval: true
```

These examples are illustrative. The schema and primitive grammar should be finalized through an RFC before compatibility commitments.

## Repository structure

```text
disinfect/
├── agent/                    Agent lifecycle and scheduling
├── cli/                      Command-line interface
├── engine/                   Policy compilation and evaluation
├── collectors/               Normalized Linux observations
├── executor/                 Typed actions and privilege boundary
├── quarantine/               Artifact storage and restoration
├── events/                   Journal schemas and backends
├── notifications/            Delivery adapters
├── schemas/                  Policy, config, event JSON Schemas
├── templates/                Official policy templates
├── packaging/
│   ├── systemd/
│   ├── deb/
│   └── rpm/
├── sdk/                      Public Python APIs and types
├── docs/
│   ├── architecture/
│   ├── threat-model.md
│   ├── policy-authoring.md
│   └── rfcs/
├── examples/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── fixtures/
│   └── vm/
├── CONTRIBUTING.md
├── SECURITY.md
├── CODE_OF_CONDUCT.md
├── LICENSE
└── README.md
```

As the implementation matures, packaging boundaries should follow independently testable components rather than preserving this exact layout at all costs.

## Testing strategy

### Unit tests

- Schema validation, including rejection of unknown and ambiguous fields.
- Selector and expression semantics.
- Stack resolution, precedence, provenance, conflict detection, and lockfiles.
- Finding deduplication and state transitions.
- Action planning, authorization, ordering, limits, and idempotency.
- Quarantine metadata and restore checks.
- Event serialization, redaction, and hash-chain verification.

### Policy contract tests

Every published template includes:

- Positive fixtures expected to match.
- Negative fixtures expected not to match.
- Expected severity, evidence, actions, and verification plan.
- Distribution and engine compatibility claims.
- Regression fixtures for resolved false positives.

### Integration tests

- Disposable containers for parsers and unprivileged collectors.
- systemd-enabled VMs for unit, timer, process, identity, permission, and reboot behavior.
- Multi-distribution matrix covering supported releases.
- Crash and restart tests at each transaction boundary.
- Concurrent drift tests and time-of-check/time-of-use races.
- Filesystem edge cases: symlinks, bind mounts, deleted files, ACLs, xattrs, read-only mounts, and low disk space.

### Security and resilience tests

- Fuzz YAML/JSON parsers, expression evaluation, file collectors, and executor protocol.
- Property tests for deterministic evaluation and composition.
- Mutation tests for safety checks.
- Privilege-boundary and systemd sandbox review.
- Malicious template test corpus.
- Tampered package, lockfile, quarantine, and event-chain tests.
- Notification outage and offline-operation tests.

No integration test should intentionally infect a developer workstation. Destructive scenarios run only inside disposable, clearly identified VMs with snapshot rollback.

## Roadmap

### Phase 0 — specification and threat model

- Publish architecture, threat model, schema RFC, and safety RFC.
- Prototype policy validation and deterministic evaluation.
- Define stable resource identities, finding lifecycle, and event schema.
- Establish project governance and security disclosure process.

### MVP — useful audit and manual containment

- Python agent and CLI on Debian/Ubuntu and one RHEL-family distribution.
- systemd service, timer, health checks, and `doctor` command.
- File, process, systemd, cron, and SSH-key primitives.
- Local YAML policies with validation and fixtures.
- Audit scans, findings, proposed action plans, and JSON output.
- Approval-gated process stop, unit stop/disable, cron/key removal, and file quarantine.
- SQLite event journal plus journald mirroring.
- Local quarantine and restoration.
- Official starter templates for common persistence locations.

### v0.2 — continuous reconciliation

- inotify-backed watchers with periodic full scans.
- Stackable templates, overlays, conflict explanation, and lockfile.
- Post-action verification, rollback records, circuit breakers, and policy simulation.
- Webhook/email notifications.
- DEB/RPM packages and broader VM test matrix.

### v0.5 — trusted community ecosystem

- Signed packages, trusted publishers, registry index, and offline mirrors.
- Template search/install/update/diff workflow.
- Official/verified/community trust tiers and revocation metadata.
- Additional identity, sudoers, package-integrity, socket, and linker primitives.
- Stable SDK for collectors and typed actions, subject to security review.

### v1.0 — production-ready local agent

- Stable v1 policy, event, and CLI contracts.
- Privilege-separated root executor with completed security audit.
- Defined upgrade, migration, backup, and recovery guarantees.
- Supported distribution matrix and reproducible packages.
- Performance targets and soak-test results.
- Operator documentation, incident runbooks, and fleet integration API.
- Signed official policy channel with transparent release process.

### Beyond v1

- Optional fleet console and centralized approvals.
- Stronger off-host transparency and attestation integrations.
- Container-host and Kubernetes-node profiles.
- Additional event sources such as auditd or eBPF where justified.
- AI-assisted policy authoring with deterministic validation and human approval.

## Future AI-assisted policy generation

AI can make policy authoring faster, but it must not become an unbounded privileged decision-maker.

Potential workflow:

1. The operator supplies an incident report, process tree, event sample, or approved-state description.
2. An assistant proposes detection rules using only registered primitives.
3. It generates positive, negative, and edge-case fixtures with an explanation of assumptions.
4. The local compiler validates syntax, types, capabilities, and conflicts.
5. A simulator runs the proposal against captured or synthetic host snapshots.
6. The assistant summarizes predicted matches, false-positive risks, action impact, and required privileges.
7. A human reviews and signs the policy.
8. The policy enters audit mode and follows the normal promotion lifecycle.

Hard boundaries:

- Generated templates cannot contain arbitrary code or shell commands.
- AI cannot grant its own action privileges, approve its own plan, or promote a rule to enforce mode.
- Generated content records model/tool provenance without embedding sensitive prompts or host data by default.
- Policies remain deterministic after generation; inference is not required during enforcement.
- Sensitive telemetry is local by default and is never sent to a model without explicit configuration and clear redaction controls.

## Security philosophy

Disinfect follows five security commitments:

1. **Containment is not recovery.** After confirmed compromise, rebuilding from trusted media and rotating secrets remains the safest path.
2. **Automation must be bounded.** Typed actions, explicit permissions, action caps, and circuit breakers limit damage from mistakes.
3. **Policies are supply-chain inputs.** Pin, sign, inspect, test, and stage them like software dependencies.
4. **The host is not a perfect witness.** Root-level compromise can deceive or disable a local agent; off-host evidence and platform integrity controls matter.
5. **Claims must match evidence.** Disinfect reports observations and actions, never an unsupported declaration that a system is clean.

Vulnerabilities in the engine, official templates, packaging, registry, or update system should be reported privately according to `SECURITY.md`. The project should publish a coordinated disclosure policy, supported-version window, signing-key rotation procedure, and advisory format before its first stable release.

## How Disinfect compares

| Capability | Disinfect | Antivirus | EDR | Config management |
|---|---:|---:|---:|---:|
| Known file signatures | Limited/optional | Core strength | Common | Not typical |
| Behavioral telemetry | Focused persistence facts | Limited to moderate | Core strength | Limited |
| Continuous desired-state repair | Core strength | Not typical | Product-dependent | Core strength |
| Human-readable containment policies | Core strength | Rare | Product-dependent | Common |
| Artifact quarantine | Core strength | Common | Common | Rare |
| Forensic evidence and response journal | Focused | Limited | Core strength | Change logs |
| Offline/local-first use | Core requirement | Common | Product-dependent | Common |
| Broad threat detection | Non-goal | Strong for known malware | Strongest breadth | Non-goal |
| Fleet investigation and hunting | Future/optional | Product-dependent | Core strength | Non-goal |

Disinfect complements these categories. Antivirus is optimized for identifying malicious content at scale. EDR correlates rich endpoint telemetry and supports investigation and response across fleets. Configuration management enforces general desired state. Disinfect combines a security-specific policy language, continuous persistence checks, reversible containment, and explicit evidence in a small local-first agent.

## Contributing

Contributions are welcome across engine code, collectors, templates, packaging, documentation, and test fixtures.

### Before submitting code

1. Open an issue or RFC for new primitives, actions, schema changes, or privilege expansion.
2. Keep changes narrow and include threat/safety implications.
3. Add unit tests and, where relevant, clean and compromised fixtures.
4. Run formatting, linting, type checking, schema tests, and the applicable integration suite.
5. Update documentation and changelog entries for user-visible behavior.
6. Include a Developer Certificate of Origin sign-off; the project may adopt a CLA only after public discussion.

### Template contributions

A template submission must include:

- A precise threat description and source references.
- Stable rule IDs and supported environments.
- Positive and negative fixtures.
- Expected findings and proposed responses.
- False-positive analysis and safe rollout guidance.
- No secrets, victim data, proprietary indicators, or arbitrary executable code.
- An OSI-compatible license and author provenance.

### Review standard

Changes touching the executor, policy compiler, signature verification, quarantine, authentication, or systemd privilege boundary require security-focused maintainer review. Maintainers may require an RFC and independent review for new destructive action classes.

The project should adopt a Code of Conduct, public governance model, documented maintainer roles, reproducible releases, and transparent decision records.

## Example quick start

The exact installation commands will be finalized once signed packages exist. The intended workflow is:

```console
# Initialize local configuration in audit mode
$ sudo disinfect init

# Validate the host and service configuration
$ sudo disinfect doctor

# Install and inspect a pinned policy template
$ sudo disinfect template install official/linux-persistence@1.0.0
$ sudo disinfect policy explain official.linux.persistence

# Scan without changing the host
$ sudo disinfect scan

# Review the proposed response and evidence
$ sudo disinfect findings list
$ sudo disinfect plan

# Enable approval-gated containment after observation
$ sudo disinfect policy enable official.linux.persistence --mode approval
```

## Success criteria

The MVP is successful when an operator can install Disinfect on a supported Linux VM, enable a tested policy in audit mode, detect representative cron/systemd/SSH persistence, inspect normalized evidence, approve a bounded response, quarantine or repair the target, verify the resulting state, restore the artifact, and reconstruct the complete sequence from the event journal.

For v1, the project should additionally demonstrate:

- No silent destructive action from invalid, ambiguous, or failed observations.
- Deterministic policy compilation and evaluation.
- Reliable recovery from agent crashes during action transactions.
- A documented low false-positive rate for official templates on supported clean images.
- A reviewed and tested privilege boundary.
- Reproducible, signed releases and policy packages.

## License

Apache License 2.0 is a strong default for the agent, SDK, schemas, and official templates because it is permissive and includes an explicit patent grant. The final choice should be recorded in a governance decision before accepting external contributions.

---

**Disinfect** is built around a deliberately modest promise: define known-bad persistence and known-good state clearly, observe continuously, respond within explicit limits, and leave enough evidence for a human to understand and reverse what happened.
