"""Command-line interface for durable audit-only scans."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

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
from .scanner import run_scan
from .store import StateStore


def _json(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _policy_validate(path: Path) -> int:
    policy = load_policy(path)
    print(f"valid: {policy.metadata.id}@{policy.metadata.version}")
    print(f"digest: {policy_digest(policy)}")
    return 0


def _init(config_path: Path, state_directory: Path, force: bool) -> int:
    write_default_config(config_path, state_directory, force=force)
    config = load_config(config_path)
    with StateStore(database_path(config_path, config)):
        pass
    print(f"configuration: {config_path.resolve()}")
    print(f"policy directory: {policy_directories(config_path, config)[0]}")
    print(f"state database: {database_path(config_path, config)}")
    print("mode: audit")
    return 0


def _configured(args: argparse.Namespace):
    config = load_config(args.config)
    return config, database_path(args.config, config)


def _require_database(path: Path) -> None:
    if not path.is_file():
        raise ConfigurationError(f"state database not found: {path}; run 'disinfect init'")


def _scan(args: argparse.Namespace) -> int:
    config, state_database = _configured(args)
    paths = args.policy or discover_policy_files(policy_directories(args.config, config))
    if not paths:
        raise PolicyLoadError("no policy files found")
    policies = load_policies(paths)
    with StateStore(state_database) as store:
        scan_id, findings, transitions = run_scan(store, policies, global_mode=config.agent.mode)
    if args.format == "json":
        _json(
            {
                "scan_id": scan_id,
                "policies": [policy.metadata.id for policy in policies],
                "findings": [item.model_dump(by_alias=True, mode="json") for item in findings],
                "transitions": transitions,
            }
        )
    else:
        print(f"Scan: {scan_id}  policies={len(policies)}  mode={config.agent.mode}")
        for finding in findings:
            resources = ", ".join(item.path for item in finding.evidence)
            print(f"{finding.severity.upper():8} {finding.policy_id}/{finding.rule_id}")
            print(f"         {finding.title}")
            print(f"         evidence: {resources}")
        transition_text = " ".join(f"{key}={value}" for key, value in transitions.items())
        print(f"{len(findings)} finding(s); {transition_text}; no changes made")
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


def _doctor(args: argparse.Namespace) -> int:
    config, state_database = _configured(args)
    checks: list[tuple[str, bool, str]] = []
    directories = policy_directories(args.config, config)
    checks.append(("configuration", True, str(args.config.resolve())))
    for directory in directories:
        checks.append(("policy directory", directory.is_dir(), str(directory)))
    checks.append(("state database", state_database.is_file(), str(state_database)))
    if state_database.is_file():
        with StateStore(state_database) as store:
            valid, count = store.verify_event_chain()
        checks.append(("event chain", valid, f"{count} event(s) verified"))
    for name, passed, detail in checks:
        print(f"{'OK' if passed else 'FAIL':4} {name}: {detail}")
    return 0 if all(item[1] for item in checks) else 1


def _add_config_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="disinfect")
    subcommands = parser.add_subparsers(dest="command", required=True)

    init = subcommands.add_parser("init", help="create an audit-only configuration")
    init.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    init.add_argument("--state-dir", type=Path, default=Path("/var/lib/disinfect"))
    init.add_argument("--force", action="store_true")

    policy = subcommands.add_parser("policy")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    validate = policy_commands.add_parser("validate")
    validate.add_argument("path", type=Path)

    scan = subcommands.add_parser("scan", help="evaluate configured policies")
    _add_config_argument(scan)
    scan.add_argument("--policy", type=Path, action="append")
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
    event_list.add_argument("--limit", type=int, choices=range(1, 1001), default=50)
    event_list.add_argument("--format", choices=("table", "json"), default="table")

    doctor = subcommands.add_parser("doctor")
    _add_config_argument(doctor)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "init":
            return _init(args.config, args.state_dir, args.force)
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
        if args.command == "doctor":
            return _doctor(args)
    except (
        ConfigurationError,
        PolicyLoadError,
        UnsupportedCondition,
        OSError,
        sqlite3.Error,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
