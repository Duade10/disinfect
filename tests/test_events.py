from datetime import UTC, datetime

from disinfect.events import make_event, verify_event


def test_event_hash_detects_tampering() -> None:
    event = make_event(
        "finding.opened",
        {"finding_id": "F-test"},
        timestamp=datetime(2026, 8, 4, tzinfo=UTC),
    )
    assert verify_event(event)
    event["payload"]["finding_id"] = "F-tampered"
    assert not verify_event(event)
