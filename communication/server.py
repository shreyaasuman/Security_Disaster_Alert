from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from config.settings import DATABASE_PATH
from storage.database import initialize_database, store_alert, log_event
from crypto.keys import load_public_key
from crypto.signatures import verify_alert, alert_fingerprint
from alerts.validation import is_expired

app = FastAPI(title="Offline Disaster Alert Receiver")
initialize_database(DATABASE_PATH)


class IncomingAlert(BaseModel):
    payload: dict
    signature: str


@app.get("/status")
def status():
    return {"status": "running", "service": "offline-disaster-alert-receiver"}


@app.post("/receive-alert")
def receive_alert(incoming: IncomingAlert):
    # For the first local demo, this trusted public key must exist on this receiver.
    public_key_path = __import__("pathlib").Path("crypto/keys/authority_public.pem")
    if not public_key_path.exists():
        raise HTTPException(
            status_code=503,
            detail="Trusted authority public key is not installed on this receiver.",
        )

    public_key = load_public_key(public_key_path)
    if not verify_alert(incoming.payload, incoming.signature, public_key):
        log_event(DATABASE_PATH, "REJECTED_INVALID_SIGNATURE", incoming.payload.get("alert_id", "unknown"))
        raise HTTPException(status_code=400, detail="Invalid digital signature.")

    if is_expired(incoming.payload):
        log_event(DATABASE_PATH, "REJECTED_EXPIRED", incoming.payload.get("alert_id", "unknown"))
        raise HTTPException(status_code=400, detail="Alert has expired.")

    fingerprint = alert_fingerprint(incoming.payload)
    inserted = store_alert(DATABASE_PATH, incoming.payload, incoming.signature, fingerprint)
    if not inserted:
        log_event(DATABASE_PATH, "REJECTED_DUPLICATE", incoming.payload["alert_id"])
        raise HTTPException(status_code=409, detail="Duplicate alert.")

    return {"accepted": True, "alert_id": incoming.payload["alert_id"], "fingerprint": fingerprint}
