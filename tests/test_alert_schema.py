
from datetime import datetime, timezone

from alerts.schema import create_alert, canonical_alert_bytes


def test_alert_creation():
    alert = create_alert(
        issuer_id="AUTHORITY_001",
        disaster_type="Flood",
        location="Bengaluru",
        severity="High",
        message="Evacuate low-lying areas immediately.",
        expires_at="2026-12-09T18:00:00+00:00",
    )

    assert alert["issuer_id"] == "AUTHORITY_001"
    assert alert["disaster_type"] == "Flood"
    assert alert["location"] == "Bengaluru"
    assert alert["severity"] == "High"
    assert alert["alert_id"] is not None
    assert alert["issued_at"] is not None


def test_alert_ids_are_unique():
    alert1 = create_alert("AUTHORITY_001", "Flood", "Bengaluru", "High", "Test", "2026-12-09T18:00:00+00:00")
    alert2 = create_alert("AUTHORITY_001", "Flood", "Bengaluru", "High", "Test", "2026-12-09T18:00:00+00:00")

    assert alert1["alert_id"] != alert2["alert_id"]


def test_canonical_serialization():
    alert = {
        "message": "Flood warning",
        "severity": "High",
        "location": "Bengaluru",
    }

    result = canonical_alert_bytes(alert)

    assert isinstance(result, bytes)
    assert b"Flood warning" in result