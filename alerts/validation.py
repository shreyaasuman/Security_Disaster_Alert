from datetime import datetime, timezone


def is_expired(payload: dict) -> bool:
    expires = datetime.fromisoformat(payload["expires_at"])
    if expires.tzinfo is None:
        raise ValueError("expires_at must include a timezone")
    return expires <= datetime.now(timezone.utc)
