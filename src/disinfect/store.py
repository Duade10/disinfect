"""SQLite persistence for scans, findings, and hash-chained events."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Iterable, Sequence
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from .events import make_event, verify_event
from .models import CollectionError, Finding

SCHEMA_VERSION = 1
MAX_EVENT_ERRORS = 100


class StateError(ValueError):
    """Invalid database state or concurrent action."""


def utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class StateStore(AbstractContextManager["StateStore"]):
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = path
        parent = path.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
            raise StateError("use a state directory owned by the agent and not writable by others")
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        except FileExistsError:
            info = path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise StateError(
                    f"expected an owner-only regular database file with a single link: {path}"
                )
            created = False
        else:
            os.close(fd)
            created = True
        self.connection = sqlite3.connect(path)
        try:
            self.connection.row_factory = sqlite3.Row
            if not created:
                self._check_schema()
            self.connection.execute("PRAGMA foreign_keys = ON")
            self.connection.execute("PRAGMA journal_mode = WAL")
            self._migrate()
        except Exception:
            self.connection.close()
            raise

    def __exit__(self, *args: object) -> None:
        self.connection.close()

    def _check_schema(self) -> None:
        tables = {
            row[0]
            for row in self.connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if not {"metadata", "scans", "findings", "events"} <= tables:
            raise StateError(f"not a Disinfect state database: {self.path}")
        version = self.connection.execute(
            "SELECT value FROM metadata WHERE key = 'schema_version'"
        ).fetchone()
        if version is None or version["value"] != str(SCHEMA_VERSION):
            raise StateError(f"unsupported database schema; expected {SCHEMA_VERSION}")

    def _migrate(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
                policy_ids_json TEXT NOT NULL,
                findings_count INTEGER
            );
            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,
                policy_id TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                mode TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                resolved_at TEXT,
                last_scan_id TEXT NOT NULL REFERENCES scans(scan_id),
                evidence_json TEXT NOT NULL,
                actions_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS findings_status_idx ON findings(status, severity);
            CREATE TABLE IF NOT EXISTS quarantines (
                id TEXT PRIMARY KEY,
                finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                repair_sha256 TEXT
            );
            CREATE TABLE IF NOT EXISTS events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                time TEXT NOT NULL,
                type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                previous_event_hash TEXT,
                event_hash TEXT NOT NULL UNIQUE
            );
            """
        )
        self.connection.execute(
            "INSERT OR IGNORE INTO metadata(key, value) VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        self.connection.commit()

    def list_quarantines(self) -> list[dict[str, Any]]:
        return [
            dict(row)
            for row in self.connection.execute(
                "SELECT * FROM quarantines ORDER BY updated_at DESC, id"
            )
        ]

    def get_quarantine(self, item_id: str) -> dict[str, Any]:
        row = self.connection.execute(
            "SELECT * FROM quarantines WHERE id = ?", (item_id,)
        ).fetchone()
        if row is None:
            raise StateError(f"quarantine not found: {item_id}")
        item = dict(row)
        # Never take the restore destination or expected bytes solely from
        # a mutable inventory row. Check against the verified action history.
        original = {key: item[key] for key in ("id", "finding_id", "path", "sha256")}
        recorded = self.connection.execute(
            """SELECT 1 FROM events WHERE type = 'quarantine.moving' AND payload_json = ?""",
            (json.dumps(original, sort_keys=True),),
        ).fetchone()
        if recorded is None:
            raise StateError(f"quarantine record differs from event history: {item_id}")
        return item

    def begin_quarantine(self, finding_id: str, path: str, digest: str) -> str:
        item_id = f"Q-{uuid4().hex}"
        now = utc_now()
        with self.connection:
            self.connection.execute(
                """INSERT INTO quarantines(id, finding_id, path, sha256, status, updated_at)
                   VALUES (?, ?, ?, ?, 'moving', ?)""",
                (item_id, finding_id, path, digest, now),
            )
            self.append_event(
                "quarantine.moving",
                {"id": item_id, "finding_id": finding_id, "path": path, "sha256": digest},
                time=now,
            )
        return item_id

    def transition_quarantine(
        self,
        item_id: str,
        expected: str,
        status: str,
        *,
        error: str | None = None,
        repair_sha256: str | None = None,
    ) -> None:
        now = utc_now()
        with self.connection:
            result = self.connection.execute(
                """UPDATE quarantines SET status=?, updated_at=?, repair_sha256=?
                   WHERE id=? AND status=?""",
                (status, now, repair_sha256, item_id, expected),
            )
            if result.rowcount != 1:
                raise StateError(f"{item_id} is not {expected}")
            self.append_event(
                "quarantine.failed" if error else f"quarantine.{status}",
                {"id": item_id, "status": status, "error": error, "repair_sha256": repair_sha256},
                time=now,
            )

    def _last_event_hash(self) -> str | None:
        row = self.connection.execute(
            "SELECT event_hash FROM events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        return row["event_hash"] if row else None

    def append_event(
        self, event_type: str, payload: dict[str, Any], *, time: str
    ) -> dict[str, Any]:
        if not self.connection.in_transaction:
            self.connection.execute("BEGIN IMMEDIATE")
        event = make_event(
            event_type,
            payload,
            previous_event_hash=self._last_event_hash(),
            timestamp=datetime.fromisoformat(time),
        )
        self.connection.execute(
            """
            INSERT INTO events(event_id, time, type, payload_json, previous_event_hash, event_hash)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                event["event_id"],
                event["time"],
                event["type"],
                json.dumps(event["payload"], sort_keys=True),
                event["previous_event_hash"],
                event["event_hash"],
            ),
        )
        return event

    def start_scan(self, policy_ids: list[str], *, time: str | None = None) -> str:
        observed_at = time or utc_now()
        scan_id = f"S-{uuid4().hex}"
        with self.connection:
            self.connection.execute(
                "INSERT INTO scans(scan_id, started_at, status, policy_ids_json) VALUES (?, ?, 'running', ?)",
                (scan_id, observed_at, json.dumps(sorted(policy_ids))),
            )
            self.append_event(
                "scan.started",
                {"scan_id": scan_id, "policy_ids": sorted(policy_ids)},
                time=observed_at,
            )
        return scan_id

    def complete_scan(
        self,
        scan_id: str,
        policy_ids: list[str],
        findings: list[Finding],
        *,
        errors: Sequence[CollectionError] = (),
        time: str | None = None,
    ) -> dict[str, int]:
        observed_at = time or utc_now()
        counts = {"opened": 0, "updated": 0, "reopened": 0, "resolved": 0}
        active_ids = {finding.finding_id for finding in findings}
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            for finding in findings:
                existing = self.connection.execute(
                    "SELECT * FROM findings WHERE finding_id = ?", (finding.finding_id,)
                ).fetchone()
                state = (
                    "opened"
                    if existing is None
                    else "reopened"
                    if existing["status"] == "resolved"
                    else "updated"
                )
                counts[state] += 1
                evidence = json.dumps(
                    [item.model_dump(mode="json") for item in finding.evidence], sort_keys=True
                )
                actions = json.dumps(
                    [
                        item.model_dump(mode="json", by_alias=True)
                        for item in finding.proposed_actions
                    ],
                    sort_keys=True,
                )
                if existing is None:
                    self.connection.execute(
                        """
                        INSERT INTO findings(
                            finding_id, policy_id, policy_version, rule_id, title, severity,
                            confidence, mode, status, first_seen, last_seen, resolved_at,
                            last_scan_id, evidence_json, actions_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, NULL, ?, ?, ?)
                        """,
                        (
                            finding.finding_id,
                            finding.policy_id,
                            finding.policy_version,
                            finding.rule_id,
                            finding.title,
                            finding.severity,
                            finding.confidence,
                            finding.mode,
                            observed_at,
                            observed_at,
                            scan_id,
                            evidence,
                            actions,
                        ),
                    )
                else:
                    self.connection.execute(
                        """
                        UPDATE findings SET policy_version = ?, title = ?, severity = ?,
                            confidence = ?, mode = ?, status = 'open', last_seen = ?,
                            resolved_at = NULL, last_scan_id = ?, evidence_json = ?, actions_json = ?
                        WHERE finding_id = ?
                        """,
                        (
                            finding.policy_version,
                            finding.title,
                            finding.severity,
                            finding.confidence,
                            finding.mode,
                            observed_at,
                            scan_id,
                            evidence,
                            actions,
                            finding.finding_id,
                        ),
                    )
                self.append_event(
                    f"finding.{state}",
                    {
                        "finding_id": finding.finding_id,
                        "policy_id": finding.policy_id,
                        "rule_id": finding.rule_id,
                        "scan_id": scan_id,
                    },
                    time=observed_at,
                )

            failures: dict[tuple[str, str], set[str]] = {}
            for error in errors:
                failures.setdefault((error.policy_id, error.rule_id), set()).add(error.scope)

            if policy_ids:
                placeholders = ",".join("?" for _ in policy_ids)
                candidates = self.connection.execute(
                    f"SELECT finding_id, policy_id, rule_id, evidence_json FROM findings "
                    f"WHERE status = 'open' AND policy_id IN ({placeholders})",
                    policy_ids,
                ).fetchall()
                for row in candidates:
                    if row["finding_id"] in active_ids:
                        continue
                    failed = failures.get((row["policy_id"], row["rule_id"]))
                    if failed and any(
                        str(scope) in failed
                        for fact in json.loads(row["evidence_json"])
                        for scope in (Path(fact["path"]), *Path(fact["path"]).parents)
                    ):
                        continue
                    counts["resolved"] += 1
                    self.connection.execute(
                        """
                        UPDATE findings SET status = 'resolved', resolved_at = ?, last_scan_id = ?
                        WHERE finding_id = ?
                        """,
                        (observed_at, scan_id, row["finding_id"]),
                    )
                    self.append_event(
                        "finding.resolved",
                        {
                            "finding_id": row["finding_id"],
                            "policy_id": row["policy_id"],
                            "rule_id": row["rule_id"],
                            "scan_id": scan_id,
                        },
                        time=observed_at,
                    )

            self.connection.execute(
                """
                UPDATE scans SET completed_at = ?, status = 'completed', findings_count = ?
                WHERE scan_id = ?
                """,
                (observed_at, len(findings), scan_id),
            )
            if errors:
                self.append_event(
                    "scan.incomplete",
                    {
                        "scan_id": scan_id,
                        "errors_count": len(errors),
                        # An upload directory can produce any number of errors.
                        "errors": [error.as_dict() for error in errors[:MAX_EVENT_ERRORS]],
                    },
                    time=observed_at,
                )
            self.append_event(
                "scan.completed",
                {"scan_id": scan_id, "findings_count": len(findings), **counts},
                time=observed_at,
            )
        return counts

    def fail_scan(self, scan_id: str, error: str, *, time: str | None = None) -> None:
        observed_at = time or utc_now()
        with self.connection:
            self.connection.execute(
                "UPDATE scans SET completed_at = ?, status = 'failed' WHERE scan_id = ?",
                (observed_at, scan_id),
            )
            self.append_event("scan.failed", {"scan_id": scan_id, "error": error}, time=observed_at)

    def list_findings(self, *, status: str | None = "open") -> list[dict[str, Any]]:
        query = "SELECT * FROM findings"
        parameters: tuple[str, ...] = ()
        if status is not None:
            query += " WHERE status = ?"
            parameters = (status,)
        query += """
            ORDER BY CASE severity
                WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                WHEN 'low' THEN 3 ELSE 4 END,
                last_seen DESC, finding_id
        """
        return [self._finding_row(row) for row in self.connection.execute(query, parameters)]

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
        ).fetchone()
        return self._finding_row(row) if row else None

    @staticmethod
    def _finding_row(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["evidence"] = json.loads(result.pop("evidence_json"))
        result["proposed_actions"] = json.loads(result.pop("actions_json"))
        return result

    def list_events(self, *, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.connection.execute(
            "SELECT * FROM events ORDER BY sequence DESC LIMIT ?", (limit,)
        ).fetchall()
        events = []
        for row in reversed(rows):
            event = dict(row)
            event["payload"] = json.loads(event.pop("payload_json"))
            event["schema_version"] = "1.0"
            events.append(event)
        return events

    def verify_event_chain(self) -> tuple[bool, int]:
        previous: str | None = None
        count = 0
        # Include SQLite's highest issued sequence in the same snapshot, even
        # when the last (or every) event has been deleted.
        rows = self.connection.execute(
            """SELECT events.*, history.last_sequence
               FROM (SELECT COALESCE(MAX(seq), 0) AS last_sequence
                     FROM sqlite_sequence WHERE name = 'events') AS history
               LEFT JOIN events ON 1 ORDER BY sequence"""
        )
        for row in rows:
            event = dict(row)
            last_sequence = event.pop("last_sequence")
            if event["sequence"] is None:
                return last_sequence == 0, 0
            if event.pop("sequence") != count + 1:
                return False, count
            try:
                event["payload"] = json.loads(event.pop("payload_json"))
            except (ValueError, TypeError):
                return False, count
            event["schema_version"] = "1.0"
            if event["previous_event_hash"] != previous or not verify_event(event):
                return False, count
            previous = event["event_hash"]
            count += 1
        return count == last_sequence, count


def severity_sort(findings: Iterable[Finding]) -> list[Finding]:
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(findings, key=lambda item: (rank[item.severity], item.policy_id, item.rule_id))
