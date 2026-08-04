"""Command-line interface for policy validation and audit scans."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import UnsupportedCondition, evaluate
from .policy import PolicyLoadError, load_policy, policy_digest


def _policy_validate(path: Path) -> int:
    policy = load_policy(path)
    print(f"valid: {policy.metadata.id}@{policy.metadata.version}")
    print(f"digest: {policy_digest(policy)}")
    return 0


def _scan(path: Path, output_format: str) -> int:
    policy = load_policy(path)
    findings = evaluate(policy)
    if output_format == "json":
        print(json.dumps([item.model_dump(by_alias=True) for item in findings], indent=2))
    else:
        print(f"Policy: {policy.metadata.id}@{policy.metadata.version} (audit evaluator)")
        for finding in findings:
            resources = ", ".join(item.path for item in finding.evidence)
            print(f"{finding.severity.upper():8} {finding.rule_id}: {finding.title}")
            print(f"         evidence: {resources}")
        print(f"{len(findings)} finding(s); no changes made")
    return 1 if findings else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="disinfect")
    subcommands = parser.add_subparsers(dest="command", required=True)

    policy = subcommands.add_parser("policy")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    validate = policy_commands.add_parser("validate")
    validate.add_argument("path", type=Path)

    scan = subcommands.add_parser("scan")
    scan.add_argument("--policy", type=Path, required=True)
    scan.add_argument("--format", choices=("table", "json"), default="table")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "policy" and args.policy_command == "validate":
            return _policy_validate(args.path)
        if args.command == "scan":
            return _scan(args.policy, args.format)
    except (PolicyLoadError, UnsupportedCondition) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
