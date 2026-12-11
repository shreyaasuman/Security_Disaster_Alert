
import json
import streamlit as st
import streamlit.components.v1 as components
import requests

from datetime import datetime, timedelta, timezone
from pathlib import Path

from alerts.schema import create_alert
from crypto.keys import load_private_key
from crypto.signatures import sign_alert, alert_fingerprint


# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
PRIVATE_KEY_PATH = BASE_DIR / "crypto" / "keys" / "authority_private.pem"

DEFAULT_RECEIVER_URL = "http://10.77.105.231:8000/receive-alert"


# --------------------------------------------------
# REUSABLE COPY BUTTON
# --------------------------------------------------

def copy_button(text, button_label, key):
    safe_text = json.dumps(text)

    components.html(
        f"""
        <button id="{key}"
            style="
                background-color:#2563eb;
                color:white;
                border:none;
                padding:10px 16px;
                border-radius:8px;
                cursor:pointer;
                font-size:14px;
                font-weight:600;
            ">
            📋 {button_label}
        </button>

        <script>
        const button = document.getElementById("{key}");

        button.addEventListener("click", async function() {{
            const text = {safe_text};

            try {{
                await navigator.clipboard.writeText(text);
                button.innerText = "✓ Copied!";
            }} catch (error) {{
                button.innerText = "Copy unavailable";
            }}
        }});
        </script>
        """,
        height=50
    )


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Disaster Alert Authority",
    page_icon="🚨",
    layout="centered"
)

st.title("🚨 Disaster Alert Authority")
st.write(
    "Create, digitally sign and transmit emergency alerts "
    "over an offline local Wi-Fi network."
)

issuer_id = "AUTHORITY_001"


# --------------------------------------------------
# ALERT CREATION FORM
# --------------------------------------------------

with st.form("alert_form"):

    disaster_type = st.selectbox(
        "Disaster Type",
        ["Flood", "Earthquake", "Cyclone", "Landslide", "Fire", "Other"]
    )

    location = st.text_input("Affected Location")

    severity = st.selectbox(
        "Severity",
        ["Low", "Medium", "High", "Critical"]
    )

    message = st.text_area("Emergency Message")

    expiry_hours = st.number_input(
        "Alert expiry (hours)",
        min_value=1,
        max_value=168,
        value=24
    )

    submitted = st.form_submit_button("Create and Sign Alert")


# --------------------------------------------------
# CREATE AND SIGN ALERT
# --------------------------------------------------

if submitted:

    if not location.strip() or not message.strip():

        st.error("Please enter both location and emergency message.")

    else:

        try:

            expires_at = (
                datetime.now(timezone.utc)
                + timedelta(hours=expiry_hours)
            ).isoformat()

            alert = create_alert(
                issuer_id=issuer_id,
                disaster_type=disaster_type,
                location=location.strip(),
                severity=severity,
                message=message.strip(),
                expires_at=expires_at
            )

            private_key = load_private_key(PRIVATE_KEY_PATH)

            signature = sign_alert(alert, private_key)

            fingerprint = alert_fingerprint(alert)

            # Save generated alert in session state
            st.session_state["alert"] = alert
            st.session_state["signature"] = signature
            st.session_state["fingerprint"] = fingerprint

            # Clear previous transmission result for the new alert
            st.session_state.pop("transmission_result", None)

        except Exception as error:

            st.error(f"Could not create signed alert: {error}")


# --------------------------------------------------
# DISPLAY GENERATED ALERT
# --------------------------------------------------

if "alert" in st.session_state:

    alert = st.session_state["alert"]
    signature = st.session_state["signature"]
    fingerprint = st.session_state["fingerprint"]

    st.success("Alert created and digitally signed!")

    # Alert JSON
    st.subheader("📄 Alert Details")

    alert_json = json.dumps(
        alert,
        indent=4,
        ensure_ascii=False
    )

    st.code(alert_json, language="json")

    copy_button(
        alert_json,
        "Copy Alert JSON",
        "copy_alert_json"
    )

    # Digital signature
    st.subheader("🔏 Digital Signature")

    st.code(signature)

    copy_button(
        signature,
        "Copy Digital Signature",
        "copy_signature"
    )

    # SHA-256 fingerprint
    st.subheader("🔐 SHA-256 Fingerprint")

    st.code(fingerprint)

    copy_button(
        fingerprint,
        "Copy Fingerprint",
        "copy_fingerprint"
    )

    st.info(
        "Keep the private key secure. Never share it with receivers. "
        "Only share the alert JSON and its digital signature."
    )


    # --------------------------------------------------
    # OFFLINE NETWORK TRANSMISSION
    # --------------------------------------------------

    st.divider()

    st.header("📡 Offline Alert Transmission")

    st.write(
        "Send the digitally signed alert to another laptop "
        "connected to the same local Wi-Fi network."
    )

    receiver_url = st.text_input(
        "Receiver API address",
        value=DEFAULT_RECEIVER_URL,
        key="receiver_url"
    )

    if st.button(
        "📡 Send Signed Alert to Receiver",
        type="primary",
        use_container_width=True
    ):

        if not receiver_url.strip():

            st.error("Please enter the receiver address.")

        else:

            try:

                # Send original payload and original signature.
                # Do not modify the signed alert.
                response = requests.post(
                    receiver_url.strip(),
                    json={
                        "payload": alert,
                        "signature": signature
                    },
                    timeout=10
                )

                if response.status_code == 200:

                    result = response.json()

                    st.session_state["transmission_result"] = {
                        "status": "success",
                        "data": result
                    }

                    st.success(
                        "Alert successfully transmitted, "
                        "verified and accepted by the receiver!"
                    )

                    st.json(result)

                elif response.status_code == 409:

                    st.session_state["transmission_result"] = {
                        "status": "duplicate",
                        "message": response.text
                    }

                    st.warning(
                        "Duplicate alert: The receiver has already "
                        "stored this alert."
                    )

                else:

                    st.session_state["transmission_result"] = {
                        "status": "rejected",
                        "code": response.status_code,
                        "message": response.text
                    }

                    st.error(
                        f"Receiver rejected the alert. "
                        f"HTTP {response.status_code}"
                    )

                    st.code(response.text)

            except requests.exceptions.ConnectionError:

                st.error(
                    "Cannot connect to the receiver. "
                    "Check that both laptops are connected to "
                    "the same hotspot and FastAPI is running."
                )

            except requests.exceptions.Timeout:

                st.error(
                    "Receiver did not respond within 10 seconds."
                )

            except requests.exceptions.RequestException as error:

                st.error(f"Transmission error: {error}")

            except ValueError:

                st.error(
                    "The receiver returned an unexpected response."
                )


    # Display previous transmission result after Streamlit reruns
    previous_result = st.session_state.get("transmission_result")

    if previous_result:

        st.subheader("📋 Latest Transmission Result")

        if previous_result["status"] == "success":

            st.success("Transmission successful.")

        elif previous_result["status"] == "duplicate":

            st.warning("This alert was already received.")

        else:

            st.error("The receiver rejected the alert.")
