
import json
import streamlit as st
from datetime import datetime, timezone
from pathlib import Path

from config.settings import DATABASE_PATH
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
DB_PATH = DATABASE_PATH
PUBLIC_KEY_PATH = BASE_DIR / "crypto" / "keys" / "authority_public.pem"


# Page configuration
st.set_page_config(
    page_title="Disaster Alert Receiver",
    page_icon="📡",
    layout="wide"
)


# Initialize database
initialize_database(DB_PATH)


# Dashboard heading
st.title("📡 Offline Disaster Alert Receiver")
st.write(
    "Verify, store and monitor disaster alerts received over the local Wi-Fi network."
)

if st.button("🔄 Refresh Dashboard"):
    st.rerun()


# --------------------------------------------------
# MANUAL ALERT VERIFICATION
# --------------------------------------------------

st.divider()
st.header("🔏 Verify Alert Manually")

st.info(
    "You can manually verify an alert by pasting its JSON and digital signature."
)

alert_json = st.text_area(
    "Alert JSON",
    height=200,
    placeholder="Paste the complete alert JSON here"
)

signature_hex = st.text_input(
    "Digital Signature (hexadecimal)",
    placeholder="Paste the signature here"
)


if st.button("Verify and Store Alert", type="primary"):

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
                    # Check expiry timestamp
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

                    st.subheader("SHA-256 Alert Fingerprint")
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

                    st.subheader("Alert Details")
                    st.json(alert)

        except json.JSONDecodeError:
            st.error("Invalid JSON. Please paste the complete alert JSON.")

        except FileNotFoundError:
            st.error("Trusted authority public key not found.")

        except Exception as error:
            st.error(f"Verification error: {error}")


# --------------------------------------------------
# DATABASE AND DASHBOARD SUMMARY
# --------------------------------------------------

st.divider()
st.header("📊 Receiver Summary")

saved_alerts = get_alerts(DB_PATH)
events = get_security_events(DB_PATH)

rejection_types = {
    "INVALID_SIGNATURE",
    "REJECTED_INVALID_SIGNATURE",
    "EXPIRED_ALERT",
    "REJECTED_EXPIRED",
    "DUPLICATE_ALERT",
    "REJECTED_DUPLICATE",
    "UNTRUSTED_ISSUER"
}

rejected_count = sum(
    1 for event in events
    if event["event_type"] in rejection_types
)

col1, col2, col3 = st.columns(3)

col1.metric("Verified Alerts Stored", len(saved_alerts))
col2.metric("Security Events", len(events))
col3.metric("Rejected Attempts", rejected_count)


# --------------------------------------------------
# RECEIVED ALERT HISTORY
# --------------------------------------------------

st.divider()
st.header("🚨 Received and Verified Alerts")

if saved_alerts:

    for index, item in enumerate(saved_alerts, start=1):

        try:
            payload = json.loads(item["payload_json"])

        except (json.JSONDecodeError, TypeError):
            st.error("Could not read a stored alert.")
            continue

        title = (
            f"{payload.get('disaster_type', 'Alert')} — "
            f"{payload.get('location', 'Unknown location')} "
            f"({payload.get('severity', 'Unknown severity')})"
        )

        with st.expander(title, expanded=(index == 1)):

            st.success("Digital signature was verified.")

            st.write("**Alert ID:**", payload.get("alert_id"))
            st.write("**Issuer:**", payload.get("issuer_id"))
            st.write("**Disaster Type:**", payload.get("disaster_type"))
            st.write("**Location:**", payload.get("location"))
            st.write("**Severity:**", payload.get("severity"))
            st.write("**Emergency Message:**", payload.get("message"))
            st.write("**Issued At:**", payload.get("issued_at"))
            st.write("**Expires At:**", payload.get("expires_at"))
            st.write("**Received At:**", item.get("received_at"))

            st.write("**SHA-256 Fingerprint:**")
            st.code(item.get("fingerprint", ""))

            with st.expander("View Original Alert JSON"):
                st.json(payload)

else:
    st.info("No verified alerts have been stored yet.")


# --------------------------------------------------
# SECURITY EVENT HISTORY
# --------------------------------------------------

st.divider()
st.header("🛡️ Security Event History")

if events:

    for event in events:

        event_type = event["event_type"]
        details = event.get("details") or ""

        if event_type in {
            "INVALID_SIGNATURE",
            "REJECTED_INVALID_SIGNATURE"
        }:
            st.error(f"❌ Invalid signature rejected — {details}")

        elif event_type in {
            "DUPLICATE_ALERT",
            "REJECTED_DUPLICATE"
        }:
            st.warning(f"⚠️ Duplicate alert rejected — {details}")

        elif event_type in {
            "EXPIRED_ALERT",
            "REJECTED_EXPIRED"
        }:
            st.warning(f"⏰ Expired alert rejected — {details}")

        elif event_type == "UNTRUSTED_ISSUER":
            st.error(f"🚫 Untrusted issuer rejected — {details}")

        else:
            st.info(f"{event_type} — {details}")

        st.caption(f"Recorded at: {event['created_at']}")

else:
    st.info("No security events recorded yet.")