"""Canonical hash-chained event records."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4


def make_event(
    event_type: str,
    payload: dict[str, Any],
    *,
    event_id: str | None = None,
    previous_event_hash: str | None = None,
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    body = {
        "schema_version": "1.0",
        "event_id": event_id or f"E-{uuid4().hex}",
        "time": (timestamp or datetime.now(UTC)).isoformat().replace("+00:00", "Z"),
        "type": event_type,
        "payload": payload,
        "previous_event_hash": previous_event_hash,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    body["event_hash"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
    return body


def verify_event(event: dict[str, Any]) -> bool:
    body = {key: value for key, value in event.items() if key != "event_hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    expected = "sha256:" + hashlib.sha256(canonical).hexdigest()
    return event.get("event_hash") == expected
