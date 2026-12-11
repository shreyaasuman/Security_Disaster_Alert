from datetime import datetime, timedelta, timezone
from config.settings import KEY_DIR
from crypto.keys import generate_key_pair, load_private_key, load_public_key
from crypto.signatures import sign_alert, verify_alert, alert_fingerprint
from alerts.schema import create_alert

private_path = KEY_DIR / "authority_private.pem"
public_path = KEY_DIR / "authority_public.pem"

if not private_path.exists() or not public_path.exists():
    generate_key_pair(private_path, public_path)

private_key = load_private_key(private_path)
public_key = load_public_key(public_path)

expiry = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
alert = create_alert(
    issuer_id="AUTHORITY-001",
    disaster_type="Flood",
    location="Bengaluru",
    severity="High",
    message="Flood warning. Move to a safer area.",
    expires_at=expiry,
)

signature = sign_alert(alert, private_key)
print("Signature valid:", verify_alert(alert, signature, public_key))
print("SHA-256 fingerprint:", alert_fingerprint(alert))

tampered_alert = dict(alert)
tampered_alert["message"] = "No flood warning."
print("Tampered alert accepted:", verify_alert(tampered_alert, signature, public_key))
