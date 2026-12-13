from pathlib import Path
import os

APP_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "GuardianX"
APP_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = APP_DIR / "guardianx.sqlite3"
LOG_PATH = APP_DIR / "guardianx.log"
