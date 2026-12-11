# Secure Offline Disaster Alert Propagation

A Python prototype for creating, digitally signing, verifying, storing and forwarding disaster alerts over a local network without internet access.

## Initial setup (Windows PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation, use Command Prompt:
```cmd
.venv\Scripts\activate.bat
```

## Run the first cryptography demo

```powershell
python -m scripts.demo_crypto
```

## Run tests

```powershell
pytest
```

## Run the receiver API locally

```powershell
uvicorn communication.server:app --host 0.0.0.0 --port 8000
```

Open `http://127.0.0.1:8000/docs` to try the API.

## Project notes

- Ed25519 signs the canonical JSON alert bytes directly.
- SHA-256 is used separately for alert fingerprints/logging.
- Receivers must use a trusted public key installed before offline operation.
- Forwarders preserve the original payload and signature; they do not re-sign alerts.
- This prototype provides authenticity and integrity, not encryption or guaranteed delivery.
