
import sqlite3
import json
from pathlib import Path


def initialize_database(db_path: str | Path) -> None:
    """Create the database and required tables."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                signature TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                received_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                details TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


def store_alert(
    db_path,
    payload: dict,
    signature: str,
    fingerprint: str
) -> bool:
    """Store a verified alert once. Return False for duplicates."""

    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO alerts
            (alert_id, payload_json, signature, fingerprint)
            VALUES (?, ?, ?, ?)
            """,
            (
                payload["alert_id"],
                json.dumps(payload, ensure_ascii=False),
                signature,
                fingerprint
            )
        )

        return cursor.rowcount == 1


def get_alerts(db_path) -> list:
    """Return all previously stored alerts."""

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY received_at DESC"
        ).fetchall()

        return [dict(row) for row in rows]


def log_event(db_path, event_type: str, details: str = "") -> None:
    """Record a security event."""

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO security_events (event_type, details)
            VALUES (?, ?)
            """,
            (event_type, details)
        )


def get_security_events(db_path) -> list:
    """Return security event history."""

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute(
            "SELECT * FROM security_events ORDER BY created_at DESC, id DESC"
        ).fetchall()

        return [dict(row) for row in rows]