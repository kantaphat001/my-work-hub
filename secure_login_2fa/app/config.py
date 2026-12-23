import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.environ.get("APP_DB_PATH", str(DATA_DIR / "auth.db")))
SECRET_KEY_FILE = DATA_DIR / ".app_secret"


def load_or_create_secret() -> bytes:
    """Load persistent secret key from env or local secret file."""
    env_secret = os.environ.get("APP_SECRET_KEY")
    if env_secret:
        return env_secret.encode("utf-8")
    if SECRET_KEY_FILE.exists():
        return SECRET_KEY_FILE.read_bytes().strip()
    generated = secrets.token_urlsafe(48).encode("utf-8")
    SECRET_KEY_FILE.write_bytes(generated)
    return generated


APP_SECRET: bytes = load_or_create_secret()
APP_NAME: str = "SecureAuth Guard"

# Session and token lifetimes (seconds)
PRE_AUTH_TTL_SECONDS: int = 300          # 5 minutes to complete 2FA
SESSION_TTL_SECONDS: int = 3600 * 8      # 8 hours absolute lifetime
SESSION_IDLE_SECONDS: int = 1800         # 30 minutes idle timeout
QR_CHALLENGE_TTL_SECONDS: int = 120      # 2 minutes for mobile QR scan approval

# Brute-force and lockout settings
MAX_FAILED_LOGINS: int = 5
LOCKOUT_DURATION_SECONDS: int = 300      # 5 minutes lockout
MAX_FAILED_2FA: int = 5

# IP Rate limiter (sliding window)
RATE_LIMIT_WINDOW_SECONDS: int = 60
RATE_LIMIT_MAX_REQUESTS: int = 20

# Cookie security flags (set APP_COOKIE_SECURE=1 when serving over HTTPS)
COOKIE_NAME: str = "secure_session_id"
QR_VERIFIER_COOKIE_NAME: str = "qr_desktop_verifier"
COOKIE_SECURE: bool = os.environ.get("APP_COOKIE_SECURE", "0") == "1"
COOKIE_SAMESITE: str = "lax"
