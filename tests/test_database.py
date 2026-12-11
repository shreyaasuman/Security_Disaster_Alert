
from storage.database import (
    initialize_database,
    store_alert,
    get_alerts,
    log_event,
    get_security_events
)


def test_alert_storage_and_duplicate_detection(tmp_path):
    db_path = tmp_path / "test.db"

    initialize_database(db_path)

    alert = {
        "alert_id": "ALERT_001",
        "issuer_id": "AUTHORITY_001",
        "message": "Test disaster alert"
    }

    first_save = store_alert(
        db_path, alert, "signature123", "fingerprint123"
    )

    second_save = store_alert(
        db_path, alert, "signature123", "fingerprint123"
    )

    assert first_save is True
    assert second_save is False

    saved_alerts = get_alerts(db_path)

    assert len(saved_alerts) == 1
    assert saved_alerts[0]["alert_id"] == "ALERT_001"


def test_security_event_logging(tmp_path):
    db_path = tmp_path / "test.db"

    initialize_database(db_path)

    log_event(
        db_path,
        "INVALID_SIGNATURE",
        "Modified alert rejected"
    )

    events = get_security_events(db_path)

    assert len(events) == 1
    assert events[0]["event_type"] == "INVALID_SIGNATURE"