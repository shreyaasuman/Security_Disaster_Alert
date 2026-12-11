import hashlib
from cryptography.exceptions import InvalidSignature
from alerts.schema import canonical_alert_bytes


def sign_alert(payload: dict, private_key) -> str:
    """Return the Ed25519 signature as a hexadecimal string."""
    return private_key.sign(canonical_alert_bytes(payload)).hex()


def verify_alert(payload: dict, signature_hex: str, public_key) -> bool:
    try:
        public_key.verify(bytes.fromhex(signature_hex), canonical_alert_bytes(payload))
        return True
    except (InvalidSignature, ValueError):
        return False


def alert_fingerprint(payload: dict) -> str:
    """SHA-256 fingerprint of the canonical alert payload (not a signature)."""
    return hashlib.sha256(canonical_alert_bytes(payload)).hexdigest()