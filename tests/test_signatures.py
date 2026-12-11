from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from crypto.signatures import sign_alert, verify_alert, alert_fingerprint


def sample_alert():
    return {
        "alert_id": "test-001",
        "issuer_id": "AUTHORITY-001",
        "disaster_type": "Flood",
        "location": "Bengaluru",
        "severity": "High",
        "message": "Flood warning",
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    }


def test_valid_signature_is_accepted():
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    payload = sample_alert()
    signature = sign_alert(payload, private)
    assert verify_alert(payload, signature, public)


def test_modified_alert_is_rejected():
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    payload = sample_alert()
    signature = sign_alert(payload, private)
    payload["message"] = "Modified message"
    assert not verify_alert(payload, signature, public)


def test_fingerprint_is_64_hex_characters():
    assert len(alert_fingerprint(sample_alert())) == 64
