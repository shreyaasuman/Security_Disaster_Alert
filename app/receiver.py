
import json
import streamlit as st
from datetime import datetime, timezone
from pathlib import Path

from crypto.keys import load_public_key
from crypto.signatures import verify_alert, alert_fingerprint
from storage.database import (
    initialize_database,
    store_alert,
    get_alerts,
    log_event,
    get_security_events
)

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "disaster_alerts.db"
PUBLIC_KEY_PATH = BASE_DIR / "crypto" / "keys" / "authority_public.pem"

# Initialize database
initialize_database(DB_PATH)

st.set_page_config(
    page_title="Disaster Alert Receiver",
    page_icon="📡",
    layout="centered"
)

st.title("📡 Disaster Alert Receiver")
st.write("Verify and securely store received disaster alerts.")

st.info("Paste the complete alert JSON and its digital signature.")

alert_json = st.text_area(
    "Alert JSON",
    height=250,
    placeholder="Paste the complete alert JSON here"
)

signature_hex = st.text_input(
    "Digital Signature (hexadecimal)",
    placeholder="Paste the signature here"
)

if st.button("Verify and Store Alert"):

    if not alert_json.strip() or not signature_hex.strip():
        st.error("Please provide both the alert JSON and signature.")

    else:
        try:
            alert = json.loads(alert_json)

            required_fields = {
                "alert_id",
                "issuer_id",
                "disaster_type",
                "location",
                "severity",
                "message",
                "issued_at",
                "expires_at"
            }

            if not isinstance(alert, dict) or not required_fields.issubset(alert):
                st.error("Alert is missing required fields.")

            elif alert["issuer_id"] != "AUTHORITY_001":
                log_event(
                    DB_PATH,
                    "UNTRUSTED_ISSUER",
                    "Alert from an untrusted issuer"
                )
                st.error("Untrusted alert issuer.")

            else:
                public_key = load_public_key(PUBLIC_KEY_PATH)

                is_valid = verify_alert(
                    alert,
                    signature_hex.strip(),
                    public_key
                )

                if not is_valid:
                    log_event(
                        DB_PATH,
                        "INVALID_SIGNATURE",
                        f"Alert ID: {alert['alert_id']}"
                    )

                    st.error(
                        "INVALID SIGNATURE: Alert may have been modified or forged."
                    )

                else:
                    # Verify expiry timestamp
                    try:
                        expiry = datetime.fromisoformat(
                            alert["expires_at"].replace("Z", "+00:00")
                        )

                        if expiry.tzinfo is None:
                            raise ValueError(
                                "Expiry timestamp must include a timezone."
                            )

                        is_expired = (
                            expiry <= datetime.now(timezone.utc)
                        )

                    except (ValueError, TypeError, AttributeError):
                        log_event(
                            DB_PATH,
                            "INVALID_EXPIRY",
                            f"Alert ID: {alert['alert_id']}"
                        )
                        st.error("Invalid expiry timestamp.")
                        st.stop()

                    st.subheader("Signature Verification")
                    st.success("Digital signature is VALID.")

                    fingerprint = alert_fingerprint(alert)

                    st.subheader("Alert Fingerprint")
                    st.code(fingerprint)

                    if is_expired:
                        log_event(
                            DB_PATH,
                            "EXPIRED_ALERT",
                            f"Alert ID: {alert['alert_id']}"
                        )
                        st.error("This alert has EXPIRED.")

                    else:
                        saved = store_alert(
                            DB_PATH,
                            alert,
                            signature_hex.strip(),
                            fingerprint
                        )

                        if saved:
                            st.success(
                                "Alert is authentic, not expired, and saved successfully!"
                            )
                        else:
                            log_event(
                                DB_PATH,
                                "DUPLICATE_ALERT",
                                f"Alert ID: {alert['alert_id']}"
                            )
                            st.warning(
                                "Duplicate alert: This alert has already been received."
                            )

                    st.subheader("Verified Alert")
                    st.json(alert)

        except json.JSONDecodeError:
            st.error("Invalid JSON. Please paste the complete alert JSON.")

        except FileNotFoundError:
            st.error("Trusted authority public key not found.")

        except Exception as error:
            st.error(f"Verification error: {error}")


# Alert history
st.divider()
st.header("📁 Received Alert History")

saved_alerts = get_alerts(DB_PATH)

if saved_alerts:
    for item in saved_alerts:
        payload = json.loads(item["payload_json"])

        with st.expander(
            f"{payload['disaster_type']} - {payload['location']} "
            f"({payload['alert_id'][:8]})"
        ):
            st.json(payload)
            st.caption(f"Received at: {item['received_at']}")
            st.caption(f"Fingerprint: {item['fingerprint']}")
else:
    st.info("No verified alerts have been stored yet.")


# Security event history
st.divider()
st.header("🔐 Security Event History")

events = get_security_events(DB_PATH)

if events:
    for event in events:
        st.write(
            f"**{event['event_type']}** — {event['details']} "
            f"({event['created_at']})"
        )
else:
    st.info("No security events recorded.")