
import json
import streamlit as st
import streamlit.components.v1 as components

from datetime import datetime, timedelta, timezone
from pathlib import Path

from alerts.schema import create_alert
from crypto.keys import load_private_key
from crypto.signatures import sign_alert, alert_fingerprint


# Project directory
BASE_DIR = Path(__file__).resolve().parent.parent
PRIVATE_KEY_PATH = BASE_DIR / "crypto" / "keys" / "authority_private.pem"


# Reusable copy button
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


# Page configuration
st.set_page_config(
    page_title="Disaster Alert Authority",
    page_icon="🚨",
    layout="centered"
)

st.title("🚨 Disaster Alert Authority")
st.write("Create and digitally sign emergency alerts.")

issuer_id = "AUTHORITY_001"


# Alert creation form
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


# Create and sign alert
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

            # Store results in session state so they remain visible
            st.session_state["alert"] = alert
            st.session_state["signature"] = signature
            st.session_state["fingerprint"] = fingerprint

        except Exception as error:
            st.error(f"Could not create signed alert: {error}")


# Display generated alert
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

    # Fingerprint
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