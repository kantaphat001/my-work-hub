import base64
import hashlib
import hmac
import io
import re
import secrets
import socket
import threading
import time
from collections import defaultdict, deque
from typing import Any

import pyotp
import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.fernet import Fernet

from app import config

ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
# Precomputed dummy hash to equalize timing when a username does not exist
DUMMY_PASSWORD_HASH: str = ph.hash("Dummy$ecurePassword!2026")

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")
COMMON_WEAK_PASSWORDS = {
    "password",
    "password123",
    "1234567890",
    "qwerty1234",
    "admin12345",
    "letmein123",
    "welcome123",
}


def _fernet() -> Fernet:
    """Derive a deterministic Fernet key from the app secret for encrypting TOTP secrets at rest."""
    digest = hashlib.sha256(config.APP_SECRET + b":totp-encryption").digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_totp_secret(secret: str) -> str:
    """Encrypt a TOTP base32 secret before storing it in SQLite."""
    return _fernet().encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_totp_secret(token: str) -> str:
    """Decrypt a stored TOTP secret."""
    return _fernet().decrypt(token.encode("utf-8")).decode("utf-8")


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def verify_dummy_password(password: str) -> None:
    """Run Argon2id verification against a dummy hash to prevent user-enumeration timing leaks."""
    verify_password(DUMMY_PASSWORD_HASH, password)


def validate_username(username: str) -> str | None:
    """Return an error message if username is invalid, else None."""
    if not USERNAME_RE.match(username):
        return "ชื่อผู้ใช้ต้องยาว 3-32 ตัวอักษร (ใช้ได้เฉพาะ a-z, 0-9, _, ., -)"
    return None


def validate_email(email: str) -> str | None:
    """Return an error message if email is invalid, else None."""
    if len(email) > 120 or not EMAIL_RE.match(email):
        return "รูปแบบอีเมลไม่ถูกต้อง"
    return None


def validate_password_strength(password: str, username: str = "") -> str | None:
    """Enforce strong password policy against brute-force and dictionary attacks."""
    if len(password) < 10:
        return "รหัสผ่านต้องมีอย่างน้อย 10 ตัวอักษร"
    if len(password) > 128:
        return "รหัสผ่านต้องไม่เกิน 128 ตัวอักษร"
    if not re.search(r"[A-Z]", password):
        return "รหัสผ่านต้องมีตัวอักษรพิมพ์ใหญ่ (A-Z) อย่างน้อย 1 ตัว"
    if not re.search(r"[a-z]", password):
        return "รหัสผ่านต้องมีตัวอักษรพิมพ์เล็ก (a-z) อย่างน้อย 1 ตัว"
    if not re.search(r"[0-9]", password):
        return "รหัสผ่านต้องมีตัวเลข (0-9) อย่างน้อย 1 ตัว"
    if not re.search(r"[^A-Za-z0-9]", password):
        return "รหัสผ่านต้องมีอักขระพิเศษอย่างน้อย 1 ตัว (เช่น !@#$%)"
    lowered = password.lower()
    if lowered in COMMON_WEAK_PASSWORDS or (username and username.lower() in lowered):
        return "รหัสผ่านคาดเดาได้ง่ายเกินไป กรุณาตั้งรหัสผ่านใหม่"
    return None


def hash_token(raw_token: str) -> str:
    """Hash a session token or OTP token with SHA-256 + server pepper for database storage."""
    return hmac.new(config.APP_SECRET, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_totp_secret() -> str:
    """Generate a cryptographically random base32 TOTP secret."""
    return pyotp.random_base32()


def build_qr_image_data_uri(payload: str) -> str:
    """Generate an inline PNG data URI from any text/URL payload."""
    qr = qrcode.QRCode(version=1, box_size=7, border=2)
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def build_totp_qr_data_uri(username: str, secret: str) -> str:
    """Generate an inline PNG data URI containing the TOTP provisioning QR code."""
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=config.APP_NAME)
    return build_qr_image_data_uri(uri)


def detect_lan_ip() -> str:
    """Best-effort detection of the host machine's LAN IPv4 address for mobile QR scanning."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()
    return "127.0.0.1"


def is_safe_qr_next_url(next_url: str | None) -> bool:
    """Allow post-login redirect only to internal QR approval path (prevents Open Redirect)."""
    if not next_url:
        return False
    return (
        next_url.startswith("/qr/approve?")
        and "//" not in next_url
        and "\\" not in next_url
        and "\n" not in next_url
        and "\r" not in next_url
    )


def create_qr_challenge(
    conn: Any,
    *,
    desktop_ip: str,
    desktop_ua: str,
    user_id: int | None = None,
) -> dict[str, Any]:
    """Create a short-lived mobile QR 2FA challenge bound to a desktop verifier secret."""
    now = int(time.time())
    conn.execute("DELETE FROM qr_challenges WHERE expires_at < ?", (now - 300,))

    challenge_id = secrets.token_urlsafe(16)
    qr_token = secrets.token_urlsafe(24)
    desktop_verifier = secrets.token_urlsafe(24)
    match_code = f"{secrets.randbelow(9000) + 1000}"
    expires_at = now + config.QR_CHALLENGE_TTL_SECONDS

    conn.execute(
        """
        INSERT INTO qr_challenges (
            challenge_id, qr_token_hash, desktop_verifier_hash, match_code,
            status, approved_user_id, desktop_ip, desktop_ua, created_at, expires_at
        )
        VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)
        """,
        (
            challenge_id,
            hash_token(qr_token),
            hash_token(desktop_verifier),
            match_code,
            user_id,
            desktop_ip,
            desktop_ua[:256],
            now,
            expires_at,
        ),
    )
    return {
        "challenge_id": challenge_id,
        "qr_token": qr_token,
        "desktop_verifier": desktop_verifier,
        "match_code": match_code,
        "expires_at": expires_at,
    }


def get_qr_challenge_for_mobile(conn: Any, challenge_id: str, qr_token: str) -> dict[str, Any] | None:
    """Validate challenge_id + qr_token from mobile scan and check expiration."""
    if not challenge_id or not qr_token:
        return None
    row = conn.execute(
        "SELECT * FROM qr_challenges WHERE challenge_id = ?",
        (challenge_id,),
    ).fetchone()
    if not row:
        return None
    if row["expires_at"] < int(time.time()):
        return None
    if not hmac.compare_digest(row["qr_token_hash"], hash_token(qr_token)):
        return None
    return dict(row)


def get_qr_challenge_for_desktop(conn: Any, challenge_id: str, desktop_verifier: str | None) -> dict[str, Any] | None:
    """Validate challenge_id + desktop_verifier cookie from the desktop browser."""
    if not challenge_id or not desktop_verifier:
        return None
    row = conn.execute(
        "SELECT * FROM qr_challenges WHERE challenge_id = ?",
        (challenge_id,),
    ).fetchone()
    if not row:
        return None
    if not hmac.compare_digest(row["desktop_verifier_hash"], hash_token(desktop_verifier)):
        return None
    return dict(row)


def verify_totp_with_anti_replay(conn: Any, user_id: int, secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code and reject replay of already-used codes."""
    cleaned = re.sub(r"\s+", "", code or "")
    if not re.fullmatch(r"\d{6}", cleaned):
        return False

    totp = pyotp.TOTP(secret)
    if not totp.verify(cleaned, valid_window=1):
        return False

    now = int(time.time())
    conn.execute("DELETE FROM used_totp_tokens WHERE expires_at < ?", (now,))

    # Tie replay key to the 30-second time step window
    time_step = now // 30
    replay_key = hash_token(f"{user_id}:{time_step}:{cleaned}")
    existing = conn.execute(
        "SELECT 1 FROM used_totp_tokens WHERE user_id = ? AND token_hash = ?",
        (user_id, replay_key),
    ).fetchone()
    if existing:
        return False

    conn.execute(
        "INSERT INTO used_totp_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
        (user_id, replay_key, now + 90),
    )
    return True


def generate_backup_codes(conn: Any, user_id: int, count: int = 6) -> list[str]:
    """Replace any old backup codes and return freshly generated single-use recovery codes."""
    conn.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
    codes: list[str] = []
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    for _ in range(count):
        part1 = "".join(secrets.choice(alphabet) for _ in range(4))
        part2 = "".join(secrets.choice(alphabet) for _ in range(4))
        raw_code = f"{part1}-{part2}"
        codes.append(raw_code)
        conn.execute(
            "INSERT INTO backup_codes (user_id, code_hash, used_at) VALUES (?, ?, NULL)",
            (user_id, hash_token(raw_code)),
        )
    return codes


def verify_and_consume_backup_code(conn: Any, user_id: int, raw_code: str) -> bool:
    """Verify a backup recovery code and mark it as permanently used."""
    normalized = (raw_code or "").strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{4}-[A-Z0-9]{4}", normalized):
        return False

    target_hash = hash_token(normalized)
    rows = conn.execute(
        "SELECT id, code_hash FROM backup_codes WHERE user_id = ? AND used_at IS NULL",
        (user_id,),
    ).fetchall()
    for row in rows:
        if hmac.compare_digest(row["code_hash"], target_hash):
            conn.execute(
                "UPDATE backup_codes SET used_at = ? WHERE id = ?",
                (int(time.time()), row["id"]),
            )
            return True
    return False


def create_session(
    conn: Any,
    *,
    user_id: int,
    stage: str,
    ip_address: str,
    user_agent: str,
) -> tuple[str, str]:
    """Create a server-side session and return (raw_session_token, csrf_token)."""
    now = int(time.time())
    ttl = config.PRE_AUTH_TTL_SECONDS if stage == "pre_2fa" else config.SESSION_TTL_SECONDS
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    conn.execute(
        """
        INSERT INTO sessions (
            token_hash, user_id, stage, csrf_token, failed_2fa_attempts,
            ip_address, user_agent, created_at, last_seen_at, expires_at
        )
        VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
        """,
        (
            hash_token(raw_token),
            user_id,
            stage,
            csrf_token,
            ip_address,
            user_agent[:256],
            now,
            now,
            now + ttl,
        ),
    )
    return raw_token, csrf_token


def get_active_session(conn: Any, raw_token: str | None) -> dict[str, Any] | None:
    """Look up an active, non-expired session and update last_seen_at."""
    if not raw_token:
        return None
    now = int(time.time())
    token_hash = hash_token(raw_token)
    row = conn.execute(
        """
        SELECT s.*, u.username, u.email, u.totp_enabled, u.totp_secret_enc
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()
    if not row:
        return None

    # Enforce absolute expiry and idle timeout
    if row["expires_at"] < now or (now - row["last_seen_at"]) > config.SESSION_IDLE_SECONDS:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        return None

    conn.execute(
        "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
        (now, token_hash),
    )
    return dict(row)


def rotate_session_to_authenticated(
    conn: Any,
    old_raw_token: str,
    *,
    user_id: int,
    ip_address: str,
    user_agent: str,
) -> tuple[str, str]:
    """Delete pre-2FA session and issue a fresh authenticated session ID (anti-session-fixation)."""
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(old_raw_token),))
    return create_session(
        conn,
        user_id=user_id,
        stage="authenticated",
        ip_address=ip_address,
        user_agent=user_agent,
    )


def delete_session(conn: Any, raw_token: str | None) -> None:
    """Terminate a specific session."""
    if raw_token:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw_token),))


def delete_all_user_sessions(conn: Any, user_id: int) -> None:
    """Terminate all active sessions belonging to a user."""
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


def generate_anon_csrf_token() -> str:
    """Generate an HMAC-signed stateless CSRF token for unauthenticated forms."""
    nonce = secrets.token_urlsafe(16)
    ts = str(int(time.time()))
    payload = f"{nonce}.{ts}"
    sig = hmac.new(config.APP_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_anon_csrf_token(token: str | None, max_age: int = 3600) -> bool:
    """Validate an HMAC-signed stateless CSRF token."""
    if not token or token.count(".") != 2:
        return False
    nonce, ts_str, sig = token.split(".", 2)
    try:
        ts = int(ts_str)
    except ValueError:
        return False
    now = int(time.time())
    if ts > now + 30 or (now - ts) > max_age:
        return False
    payload = f"{nonce}.{ts_str}"
    expected_sig = hmac.new(config.APP_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected_sig)


def verify_session_csrf(session: dict[str, Any], submitted_token: str | None) -> bool:
    """Constant-time validation of session-bound CSRF token."""
    if not submitted_token:
        return False
    return hmac.compare_digest(session["csrf_token"], submitted_token)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding window rate limiter keyed by client IP + route group."""

    def __init__(self, window_seconds: int, max_requests: int) -> None:
        self.window_seconds = window_seconds
        self.max_requests = max_requests
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        """Check whether request is allowed; return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all recorded hits (useful for testing)."""
        with self._lock:
            self._hits.clear()


ip_rate_limiter = SlidingWindowRateLimiter(
    window_seconds=config.RATE_LIMIT_WINDOW_SECONDS,
    max_requests=config.RATE_LIMIT_MAX_REQUESTS,
)
