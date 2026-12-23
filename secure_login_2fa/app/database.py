import sqlite3
import time
from contextlib import contextmanager
from typing import Iterator

from app import config


def get_connection() -> sqlite3.Connection:
    """Create a configured SQLite connection with row factory and foreign keys."""
    conn = sqlite3.connect(str(config.DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


@contextmanager
def db_session() -> Iterator[sqlite3.Connection]:
    """Context manager that commits on success and rolls back on error."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create database schema if not already present."""
    with db_session() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                totp_secret_enc TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS backup_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                used_at INTEGER,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                stage TEXT NOT NULL CHECK (stage IN ('pre_2fa', 'authenticated')),
                csrf_token TEXT NOT NULL,
                failed_2fa_attempts INTEGER NOT NULL DEFAULT 0,
                ip_address TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS used_totp_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT,
                event_type TEXT NOT NULL,
                detail TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS qr_challenges (
                challenge_id TEXT PRIMARY KEY,
                qr_token_hash TEXT NOT NULL,
                desktop_verifier_hash TEXT NOT NULL,
                match_code TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('pending', 'scanned', 'approved', 'rejected', 'claimed')),
                approved_user_id INTEGER,
                desktop_ip TEXT NOT NULL,
                desktop_ua TEXT NOT NULL,
                mobile_ip TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (approved_user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_used_totp_lookup ON used_totp_tokens(user_id, token_hash);
            CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_qr_expires ON qr_challenges(expires_at);
            """
        )


def log_audit_event(
    conn: sqlite3.Connection,
    *,
    user_id: int | None,
    username: str | None,
    event_type: str,
    detail: str,
    ip_address: str,
    user_agent: str,
) -> None:
    """Record a security event in the audit log."""
    conn.execute(
        """
        INSERT INTO audit_logs (user_id, username, event_type, detail, ip_address, user_agent, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, username, event_type, detail, ip_address, user_agent[:256], int(time.time())),
    )
