from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
KEY_DIR = PROJECT_ROOT / "crypto" / "keys"
DATABASE_PATH = DATA_DIR / "alerts.db"

DATA_DIR.mkdir(exist_ok=True)
KEY_DIR.mkdir(parents=True, exist_ok=True)
