import json
from datetime import datetime, timezone
from uuid import uuid4


def create_alert(
    issuer_id: str,
    disaster_type: str,
    location: str,
    severity: str,
    message: str,
    expires_at: str,
) -> dict:
    return {
        "alert_id": str(uuid4()),
        "issuer_id": issuer_id,
        "disaster_type": disaster_type,
        "location": location,
        "severity": severity,
        "message": message,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": expires_at,
    }


def canonical_alert_bytes(payload: dict) -> bytes:
    """Serialize consistently so signing and verification use identical bytes."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
