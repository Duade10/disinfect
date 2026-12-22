"""Command-line interface for Linux file detection and response."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from . import __version__, templates
from .config import (
    DEFAULT_CONFIG_PATH,
    ConfigurationError,
    database_path,
    load_config,
    policy_directories,
    write_default_config,
)
from .engine import UnsupportedCondition
from .policy import (
    PolicyLoadError,
    discover_policy_files,
    load_policies,
    load_policy,
    policy_digest,
)
from .response import Responder, ResponseError
from .scanner import run_scan
from .store import StateError, StateStore, utc_now


def _display(value: object) -> str:
    """Keep file names containing control characters on one terminal line."""
    text = str(value)
    return text if text.isprintable() else ascii(text)


def _summary(messages: list[str], limit: int = 20) -> str:
    text = "; ".join(messages[:limit])
    return f"{text}; and {len(messages) - limit} more" if len(messages) > limit else text


def _json(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _policy_validate(path: Path) -> int:
    policy = load_policy(path)
    print(f"valid: {policy.metadata.id}@{policy.metadata.version}")
    print(f"digest: {policy_digest(policy)}")
    return 0


def _template(args: argparse.Namespace) -> int:
    if args.action == "list":
        catalog = templates.VERSIONS if args.all_versions else templates.CATALOG
        entries = [
            spec for spec in catalog.values() if not args.category or spec.category == args.category
        ]
        if args.format == "json":
            _json(
                [
                    {
                        "name": spec.name,
                        "version": spec.version,
                        "category": spec.category,
                        "description": spec.description,
                        "path": spec.path,
                        "path_kind": spec.path_kind,
                        "modes": spec.modes,
                        "sha256": spec.digest,
                        "latest": spec == templates.CATALOG[spec.name],
                    }
                    for spec in entries
                ]
            )
        else:
            for spec in entries:
                digest = f"  --sha256 ({spec.digest})" if spec.digest else ""
                print(
                    f"{spec.category:10} {spec.ref:26} {','.join(spec.modes):24} {spec.description}"
                )
                print(f"{'':10} --path {spec.path} ({spec.path_kind}){digest}")
        return 0
    policy = templates.render(
        args.name, path=args.path, sha256=args.sha256, mode=args.mode, policy_id=args.id
    )
    if args.action == "show":
        print(templates.as_yaml(policy), end="")
    else:
        destination = templates.install(policy, args.config)
        print(f"installed: {destination}  policy mode={policy.defaults.mode}")
    return 0


def _init(args: argparse.Namespace) -> int:
    config_path = args.config
    write_default_config(
        config_path,
        args.state_dir,
        force=args.force,
        mode=args.mode,
        allowed_directories=args.allow_dir,
    )
    config = load_config(config_path)
    with StateStore(database_path(config_path, config)):
        pass
    print(f"configuration: {config_path.resolve()}")
    print(f"policy directory: {policy_directories(config_path, config)[0]}")
    print(f"state database: {database_path(config_path, config)}")
    print(f"mode: {config.agent.mode}")
    return 0


def _configured(args: argparse.Namespace):
    config = load_config(args.config)
    return config, database_path(args.config, config)


def _require_database(path: Path) -> None:
    if not path.is_file():
        raise ConfigurationError(f"state database not found: {path}; run 'disinfect init'")


def _policies(paths: list[Path]):
    if not paths:
        raise PolicyLoadError("no policy files found")
    return load_policies(paths)


def _scan(args: argparse.Namespace) -> int:
    config, state_database = _configured(args)
    paths = args.policy or discover_policy_files(policy_directories(args.config, config))
    policies = _policies(paths)
    preview = bool(args.audit or args.policy)
    mode = "audit" if preview else config.agent.mode
    quarantined = []
    response_error = None
    with StateStore(state_database) as store:
        # A preview records what a normal scan would. Evaluating it in audit mode would
        # change finding identities and close pending approvals.
        scan_id, findings, transitions, errors = run_scan(
            store, policies, global_mode=config.agent.mode
        )
        if preview:
            findings = [f.model_copy(update={"mode": "audit"}) for f in findings]
        automatic = [f for f in findings if f.mode == "enforce" and f.proposed_actions]
        if automatic:
            failures: list[str] = []
            try:
                responder = Responder(store, config, args.config)
                failures = responder.errors
                quarantined.extend(responder.quarantine(automatic, policies, partial=True))
            except (ResponseError, StateError, OSError) as exc:
                failures.append(str(exc))
            if failures:
                response_error = _summary(failures)
                with store.connection:
                    store.append_event(
                        "response.failed",
                        {"scan_id": scan_id, "error": response_error},
                        time=utc_now(),
                    )
                print(
                    f"error: {_display(response_error)}; check quarantine list for completed actions",
                    file=sys.stderr,
                )
    for error in errors[:20]:
        print(f"error: {_display(error.path)}: {_display(error.message)}", file=sys.stderr)
    if len(errors) > 20:
        print(f"error: {len(errors) - 20} more paths not inspected", file=sys.stderr)
    if args.format == "json":
        _json(
            {
                "scan_id": scan_id,
                "policies": [policy.metadata.id for policy in policies],
                "findings": [item.model_dump(by_alias=True, mode="json") for item in findings],
                "transitions": transitions,
                "mode": mode,
                "quarantined": quarantined,
                "response_error": response_error,
                "errors": [error.as_dict() for error in errors],
            }
        )
    else:
        print(f"Scan: {scan_id}  policies={len(policies)}  mode={mode}")
        for finding in findings:
            resources = ", ".join(_display(item.path) for item in finding.evidence)
            print(f"{finding.severity.upper():8} {finding.policy_id}/{finding.rule_id}")
            print(f"         {finding.title}  {finding.finding_id}  mode={finding.mode}")
            print(f"         evidence: {resources}")
        transition_text = " ".join(f"{key}={value}" for key, value in transitions.items())
        print(f"{len(findings)} finding(s); {transition_text}")
        for item_id in quarantined:
            print(f"quarantined: {item_id}")
        if errors:
            print(f"scan incomplete: {len(errors)} error(s)")
        if not automatic:
            print("no changes made")
    if response_error or errors:
        return 2
    return 1 if findings else 0


def _findings_list(args: argparse.Namespace) -> int:
    _, state_database = _configured(args)
    _require_database(state_database)
    status = None if args.status == "all" else args.status
    with StateStore(state_database) as store:
        findings = store.list_findings(status=status)
    if args.format == "json":
        _json(findings)
    else:
        for finding in findings:
            print(
                f"{finding['severity'].upper():8} {finding['status'].upper():8} "
                f"{finding['finding_id']} {finding['policy_id']}/{finding['rule_id']}"
            )
        print(f"{len(findings)} finding(s)")
    return 0


def _findings_show(args: argparse.Namespace) -> int:
    _, state_database = _configured(args)
    _require_database(state_database)
    with StateStore(state_database) as store:
        finding = store.get_finding(args.finding_id)
    if finding is None:
        print(f"error: finding not found: {args.finding_id}", file=sys.stderr)
        return 1
    _json(finding)
    return 0


def _events_list(args: argparse.Namespace) -> int:
    _, state_database = _configured(args)
    _require_database(state_database)
    with StateStore(state_database) as store:
        events = store.list_events(limit=args.limit)
    if args.format == "json":
        _json(events)
    else:
        for event in events:
            print(f"{event['sequence']:6} {event['time']} {event['type']:20} {event['event_id']}")
        print(f"{len(events)} event(s)")
    return 0


def _respond(args: argparse.Namespace) -> int:
    config, state_database = _configured(args)
    _require_database(state_database)
    with StateStore(state_database) as store:
        if args.command == "quarantine" and args.action == "list":
            records = store.list_quarantines()
            if args.format == "json":
                _json(records)
            else:
                for item in records:
                    print(f"{item['id']}  {item['status']:12}  {_display(item['path'])}")
                print(f"{len(records)} record(s)")
            return 0
        responder = Responder(store, config, args.config)
        if args.command == "repair":
            path = responder.recover(args.id, source=args.source, sha256=args.sha256)
            print(f"repaired: {_display(path)}")
        elif args.action == "restore":
            print(f"restored: {_display(responder.recover(args.id))}")
        else:
            policies = _policies(discover_policy_files(policy_directories(args.config, config)))
            for item_id in responder.approve(args.finding_id, policies):
                print(f"quarantined: {item_id}")
            if responder.errors:
                print(f"error: {_display(_summary(responder.errors))}", file=sys.stderr)
                return 2
    return 0


def _doctor(args: argparse.Namespace) -> int:
    config, state_database = _configured(args)
    checks: list[tuple[str, bool, str]] = []
    directories = policy_directories(args.config, config)
    checks.append(("configuration", True, str(args.config.resolve())))
    for directory in directories:
        checks.append(("policy directory", directory.is_dir(), str(directory)))
    try:
        policies = _policies(discover_policy_files(directories))
        checks.append(("policies", True, f"{len(policies)} valid, agent mode={config.agent.mode}"))
    except PolicyLoadError as exc:
        checks.append(("policies", False, str(exc)))
    if config.agent.mode != "audit":
        for directory in config.containment.allowedDirectories:
            target = Path(directory)
            allowed = target.is_dir() and target.resolve() == target
            if allowed and state_database.is_file():
                allowed = target.stat().st_dev == state_database.stat().st_dev
            checks.append(("containment directory on state filesystem", allowed, directory))
    checks.append(("state database", state_database.is_file(), str(state_database)))
    if state_database.is_file():
        with StateStore(state_database) as store:
            valid, count = store.verify_event_chain()
            pending = [
                q["id"]
                for q in store.list_quarantines()
                if q["status"] in {"moving", "restoring", "repairing"}
            ]
            checks.append(("unfinished actions", not pending, ", ".join(pending) or "none"))
        checks.append(("event chain", valid, f"{count} event(s) verified"))
    for name, passed, detail in checks:
        print(f"{'OK' if passed else 'FAIL':4} {name}: {detail}")
    return 0 if all(item[1] for item in checks) else 1


def _add_config_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="disinfect")
    parser.add_argument("--version", action="version", version=f"disinfect {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)

    init = subcommands.add_parser("init", help="create a configuration (default: audit)")
    init.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    init.add_argument("--state-dir", type=Path, default=Path("/var/lib/disinfect"))
    init.add_argument("--mode", choices=("audit", "approval", "enforce"), default="audit")
    init.add_argument(
        "--allow-dir",
        type=Path,
        action="append",
        help="allow responses to direct children of this directory (repeatable)",
    )
    init.add_argument("--force", action="store_true")

    policy = subcommands.add_parser("policy")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    validate = policy_commands.add_parser("validate")
    validate.add_argument("path", type=Path)

    template = subcommands.add_parser("template", help="browse and install built-in policies")
    catalog = template.add_subparsers(dest="action", required=True)
    listing = catalog.add_parser("list", help="show supported versions, modes and inputs")
    listing.add_argument("--category", choices=templates.CATEGORIES)
    listing.add_argument("--all-versions", action="store_true", help="include previous revisions")
    listing.add_argument("--format", choices=("table", "json"), default="table")
    show = catalog.add_parser("show", help="preview a policy as YAML")
    install = catalog.add_parser("install", help="create a policy in the configured directory")
    _add_config_argument(install)
    for command in (show, install):
        command.add_argument(
            "name", metavar="NAME[@VERSION]", help="use the latest or pin a revision"
        )
        command.add_argument("--path", help="absolute file or directory to monitor")
        command.add_argument("--sha256", help="trusted baseline or known unwanted digest")
        command.add_argument("--id", help="unique policy ID (default: local.NAME)")
        command.add_argument("--mode", choices=("audit", "approval", "enforce"), default="audit")

    scan = subcommands.add_parser("scan", help="evaluate configured policies")
    _add_config_argument(scan)
    scan.add_argument(
        "--policy", type=Path, action="append", help="audit an explicit policy (repeatable)"
    )
    scan.add_argument(
        "--audit", action="store_true", help="suppress active responses for this scan"
    )
    scan.add_argument("--format", choices=("table", "json"), default="table")

    findings = subcommands.add_parser("findings")
    finding_commands = findings.add_subparsers(dest="finding_command", required=True)
    finding_list = finding_commands.add_parser("list")
    _add_config_argument(finding_list)
    finding_list.add_argument("--status", choices=("open", "resolved", "all"), default="open")
    finding_list.add_argument("--format", choices=("table", "json"), default="table")
    finding_show = finding_commands.add_parser("show")
    _add_config_argument(finding_show)
    finding_show.add_argument("finding_id")

    events = subcommands.add_parser("events")
    event_commands = events.add_subparsers(dest="event_command", required=True)
    event_list = event_commands.add_parser("list")
    _add_config_argument(event_list)
    event_list.add_argument(
        "--limit", type=int, choices=range(1, 1001), metavar="1..1000", default=50
    )
    event_list.add_argument("--format", choices=("table", "json"), default="table")

    quarantine = subcommands.add_parser("quarantine", help="manage isolated files")
    actions = quarantine.add_subparsers(dest="action", required=True)
    listing = actions.add_parser("list", help="show quarantine history and IDs")
    _add_config_argument(listing)
    listing.add_argument("--format", choices=("table", "json"), default="table")
    approve = actions.add_parser("apply", help="approve quarantine for an open finding")
    _add_config_argument(approve)
    approve.add_argument("finding_id")
    restore = actions.add_parser("restore", help="return a false positive to its original path")
    _add_config_argument(restore)
    restore.add_argument("id", metavar="QUARANTINE_ID")

    repair = subcommands.add_parser("repair", help="install a verified clean replacement")
    _add_config_argument(repair)
    repair.add_argument("id", metavar="QUARANTINE_ID")
    repair.add_argument("--source", type=Path, required=True)
    repair.add_argument("--sha256", required=True, help="trusted SHA-256 of the clean file")
    doctor = subcommands.add_parser("doctor")
    _add_config_argument(doctor)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "init":
            return _init(args)
        if args.command == "template":
            return _template(args)
        if args.command == "policy" and args.policy_command == "validate":
            return _policy_validate(args.path)
        if args.command == "scan":
            return _scan(args)
        if args.command == "findings" and args.finding_command == "list":
            return _findings_list(args)
        if args.command == "findings" and args.finding_command == "show":
            return _findings_show(args)
        if args.command == "events" and args.event_command == "list":
            return _events_list(args)
        if args.command in {"quarantine", "repair"}:
            return _respond(args)
        if args.command == "doctor":
            return _doctor(args)
    except (
        ConfigurationError,
        PolicyLoadError,
        UnsupportedCondition,
        ResponseError,
        StateError,
        json.JSONDecodeError,
        OSError,
        sqlite3.Error,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
