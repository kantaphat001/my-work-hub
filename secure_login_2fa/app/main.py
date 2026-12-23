import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from urllib.parse import urlencode

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app import config, database, security

APP_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


def format_timestamp(ts: int) -> str:
    """Format Unix timestamp into local readable string for Jinja templates."""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


templates.env.filters["datetime"] = format_timestamp


def seed_demo_user() -> None:
    """Seed a default demo account for testing if not already present."""
    with database.db_session() as conn:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", ("demo",)).fetchone()
        if not existing:
            cur = conn.execute(
                """
                INSERT INTO users (username, email, password_hash, totp_secret_enc, totp_enabled, created_at)
                VALUES (?, ?, ?, NULL, 1, ?)
                """,
                ("demo", "demo@example.com", security.hash_password("Demo@Secure2026!"), int(time.time())),
            )
            security.generate_backup_codes(conn, cur.lastrowid, count=6)


@asynccontextmanager
async def lifespan(_: FastAPI):
    database.init_db()
    seed_demo_user()
    yield


app = FastAPI(title=config.APP_NAME, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Apply strict HTTP security headers to protect against XSS, clickjacking, and MIME sniffing."""
    response: Response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not request.url.path.startswith("/static"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


def get_client_ip(request: Request) -> str:
    """Get client IP directly from connection socket to avoid X-Forwarded-For spoofing."""
    return request.client.host if request.client else "unknown"


def get_user_agent(request: Request) -> str:
    return request.headers.get("user-agent", "unknown")


def set_session_cookie(response: Response, raw_token: str, max_age: int) -> None:
    response.set_cookie(
        key=config.COOKIE_NAME,
        value=raw_token,
        max_age=max_age,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite=config.COOKIE_SAMESITE,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=config.COOKIE_NAME, path="/")


def check_rate_limit(request: Request, scope: str) -> int | None:
    """Return retry_after seconds if IP is rate limited, else None."""
    ip = get_client_ip(request)
    allowed, retry_after = security.ip_rate_limiter.allow(f"{scope}:{ip}")
    return None if allowed else retry_after


def resolve_qr_base_url(request: Request) -> str:
    """Resolve a mobile-reachable base URL (replacing localhost/127.0.0.1 with LAN IP)."""
    host = request.url.hostname or "127.0.0.1"
    if host in ("127.0.0.1", "localhost", "::1"):
        lan_ip = security.detect_lan_ip()
        port = request.url.port
        port_part = f":{port}" if port and port not in (80, 443) else ""
        return f"{request.url.scheme}://{lan_ip}{port_part}"
    return str(request.base_url).rstrip("/")


def render_login(
    request: Request,
    *,
    error: str | None = None,
    info: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "csrf_token": security.generate_anon_csrf_token(),
            "error": error,
            "info": info,
        },
        status_code=status_code,
    )


@app.get("/", response_class=HTMLResponse)
def root(request: Request):
    raw_token = request.cookies.get(config.COOKIE_NAME)
    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if not session:
            return RedirectResponse(url="/login", status_code=303)
        if session["stage"] == "authenticated":
            return RedirectResponse(url="/dashboard", status_code=303)
        return RedirectResponse(url="/verify-2fa", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, msg: str | None = None):
    raw_token = request.cookies.get(config.COOKIE_NAME)
    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if session and session["stage"] == "authenticated":
            return RedirectResponse(url="/dashboard", status_code=303)

    info_map = {
        "registered": "สร้างบัญชีเรียบร้อยแล้ว! กรุณาเข้าสู่ระบบ",
        "logged_out": "ออกจากระบบเรียบร้อยแล้ว",
        "logged_out_all": "ออกจากระบบทุกอุปกรณ์เรียบร้อยแล้ว",
        "session_expired": "เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่",
        "2fa_rejected": "การยืนยันบนมือถือถูกปฏิเสธ กรุณาเข้าสู่ระบบใหม่อีกครั้ง",
        "2fa_expired": "QR Code หมดอายุแล้ว กรุณาเข้าสู่ระบบใหม่อีกครั้ง",
    }
    return render_login(request, info=info_map.get(msg))


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    csrf_token: str = Form(""),
):
    ip = get_client_ip(request)
    ua = get_user_agent(request)

    retry_after = check_rate_limit(request, "auth")
    if retry_after is not None:
        return render_login(
            request,
            error=f"มีการส่งคำขอถี่เกินไป กรุณารอ {retry_after} วินาทีแล้วลองใหม่",
            status_code=429,
        )

    if not security.verify_anon_csrf_token(csrf_token):
        return render_login(request, error="CSRF token ไม่ถูกต้องหรือหมดอายุ กรุณาลองใหม่", status_code=403)

    clean_username = username.strip()
    now = int(time.time())
    failure: tuple[str, int] | None = None

    with database.db_session() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (clean_username,)).fetchone()
        if not user:
            security.verify_dummy_password(password)
            database.log_audit_event(
                conn,
                user_id=None,
                username=clean_username[:32] or "(empty)",
                event_type="LOGIN_FAILED",
                detail="Unknown username attempt (timing-equalized)",
                ip_address=ip,
                user_agent=ua,
            )
            failure = ("ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง", 401)
        elif user["locked_until"] > now:
            remaining = user["locked_until"] - now
            database.log_audit_event(
                conn,
                user_id=user["id"],
                username=user["username"],
                event_type="LOGIN_BLOCKED_LOCKOUT",
                detail=f"Blocked login during lockout ({remaining}s left)",
                ip_address=ip,
                user_agent=ua,
            )
            failure = (f"บัญชีถูกระงับชั่วคราวเพื่อความปลอดภัย กรุณารออีก {remaining} วินาที", 423)
        elif not security.verify_password(user["password_hash"], password):
            attempts = user["failed_attempts"] + 1
            if attempts >= config.MAX_FAILED_LOGINS:
                locked_until = now + config.LOCKOUT_DURATION_SECONDS
                conn.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                    (locked_until, user["id"]),
                )
                database.log_audit_event(
                    conn,
                    user_id=user["id"],
                    username=user["username"],
                    event_type="ACCOUNT_LOCKED",
                    detail=f"Account locked for {config.LOCKOUT_DURATION_SECONDS}s after {config.MAX_FAILED_LOGINS} failed logins",
                    ip_address=ip,
                    user_agent=ua,
                )
                failure = ("กรอกรหัสผ่านผิดเกินกำหนด บัญชีถูกระงับชั่วคราว 5 นาที", 423)
            else:
                conn.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (attempts, user["id"]))
                database.log_audit_event(
                    conn,
                    user_id=user["id"],
                    username=user["username"],
                    event_type="LOGIN_FAILED",
                    detail=f"Invalid password ({attempts}/{config.MAX_FAILED_LOGINS})",
                    ip_address=ip,
                    user_agent=ua,
                )
                failure = ("ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง", 401)
        else:
            conn.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?", (user["id"],))
            raw_session, _ = security.create_session(
                conn,
                user_id=user["id"],
                stage="pre_2fa",
                ip_address=ip,
                user_agent=ua,
            )
            database.log_audit_event(
                conn,
                user_id=user["id"],
                username=user["username"],
                event_type="LOGIN_STAGE1_OK",
                detail="Password verified; awaiting mobile 2FA scan confirmation",
                ip_address=ip,
                user_agent=ua,
            )

    if failure is not None:
        return render_login(request, error=failure[0], status_code=failure[1])

    response = RedirectResponse(url="/verify-2fa", status_code=303)
    set_session_cookie(response, raw_session, config.PRE_AUTH_TTL_SECONDS)
    return response


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse(
        request,
        "register.html",
        {"csrf_token": security.generate_anon_csrf_token(), "error": None},
    )


@app.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    username: str = Form(""),
    email: str = Form(""),
    password: str = Form(""),
    confirm_password: str = Form(""),
    csrf_token: str = Form(""),
):
    ip = get_client_ip(request)
    ua = get_user_agent(request)

    def fail(msg: str, code: int = 400):
        return templates.TemplateResponse(
            request,
            "register.html",
            {"csrf_token": security.generate_anon_csrf_token(), "error": msg},
            status_code=code,
        )

    retry_after = check_rate_limit(request, "auth")
    if retry_after is not None:
        return fail(f"ส่งคำขอถี่เกินไป กรุณารอ {retry_after} วินาที", 429)

    if not security.verify_anon_csrf_token(csrf_token):
        return fail("CSRF token ไม่ถูกต้อง กรุณาลองใหม่", 403)

    clean_username = username.strip()
    clean_email = email.strip().lower()

    if err := security.validate_username(clean_username):
        return fail(err)
    if err := security.validate_email(clean_email):
        return fail(err)
    if password != confirm_password:
        return fail("รหัสผ่านและยืนยันรหัสผ่านไม่ตรงกัน")
    if err := security.validate_password_strength(password, clean_username):
        return fail(err)

    with database.db_session() as conn:
        dup = conn.execute(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (clean_username, clean_email),
        ).fetchone()
        if dup:
            return fail("ชื่อผู้ใช้หรืออีเมลนี้ถูกใช้งานแล้ว", 409)

        pw_hash = security.hash_password(password)
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, totp_secret_enc, totp_enabled, created_at)
            VALUES (?, ?, ?, NULL, 1, ?)
            """,
            (clean_username, clean_email, pw_hash, int(time.time())),
        )
        user_id = cur.lastrowid
        security.generate_backup_codes(conn, user_id, count=6)
        database.log_audit_event(
            conn,
            user_id=user_id,
            username=clean_username,
            event_type="USER_REGISTERED",
            detail="New website account created",
            ip_address=ip,
            user_agent=ua,
        )

    return RedirectResponse(url="/login?msg=registered", status_code=303)


@app.get("/verify-2fa", response_class=HTMLResponse)
def verify_2fa_page(request: Request, error: str | None = None):
    raw_token = request.cookies.get(config.COOKIE_NAME)
    ip = get_client_ip(request)
    ua = get_user_agent(request)
    base_url = resolve_qr_base_url(request)

    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if not session:
            return RedirectResponse(url="/login?msg=session_expired", status_code=303)
        if session["stage"] == "authenticated":
            return RedirectResponse(url="/dashboard", status_code=303)

        qr = security.create_qr_challenge(
            conn,
            desktop_ip=ip,
            desktop_ua=ua,
            user_id=session["user_id"],
        )

    mobile_url = f"{base_url}/2fa/mobile?{urlencode({'cid': qr['challenge_id'], 't': qr['qr_token']})}"
    qr_image_uri = security.build_qr_image_data_uri(mobile_url)

    response = templates.TemplateResponse(
        request,
        "verify_2fa.html",
        {
            "csrf_token": session["csrf_token"],
            "username": session["username"],
            "qr_cid": qr["challenge_id"],
            "qr_match_code": qr["match_code"],
            "qr_image_uri": qr_image_uri,
            "qr_expires_in": config.QR_CHALLENGE_TTL_SECONDS,
            "error": error,
        },
    )
    response.set_cookie(
        key=config.QR_VERIFIER_COOKIE_NAME,
        value=qr["desktop_verifier"],
        max_age=config.QR_CHALLENGE_TTL_SECONDS + 30,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite=config.COOKIE_SAMESITE,
        path="/",
    )
    return response


@app.get("/2fa/status")
def twofa_status(request: Request, cid: str = ""):
    raw_token = request.cookies.get(config.COOKIE_NAME)
    verifier = request.cookies.get(config.QR_VERIFIER_COOKIE_NAME)

    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if not session or session["stage"] != "pre_2fa":
            return JSONResponse({"status": "invalid"}, status_code=401)
        challenge = security.get_qr_challenge_for_desktop(conn, cid, verifier)
        if not challenge or challenge["approved_user_id"] != session["user_id"]:
            return JSONResponse({"status": "invalid"}, status_code=404)

        now = int(time.time())
        if challenge["expires_at"] < now and challenge["status"] in ("pending", "scanned"):
            return JSONResponse({"status": "expired", "expires_in": 0})
        return JSONResponse(
            {
                "status": challenge["status"],
                "expires_in": max(0, challenge["expires_at"] - now),
            }
        )


@app.post("/2fa/complete")
def twofa_complete(request: Request, cid: str = Form(""), csrf_token: str = Form("")):
    ip = get_client_ip(request)
    ua = get_user_agent(request)
    raw_token = request.cookies.get(config.COOKIE_NAME)
    verifier = request.cookies.get(config.QR_VERIFIER_COOKIE_NAME)

    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if not session or session["stage"] != "pre_2fa":
            return RedirectResponse(url="/login?msg=session_expired", status_code=303)
        if not security.verify_session_csrf(session, csrf_token):
            return HTMLResponse("Forbidden: Invalid CSRF token", status_code=403)

        challenge = security.get_qr_challenge_for_desktop(conn, cid, verifier)
        now = int(time.time())
        if not challenge or challenge["approved_user_id"] != session["user_id"] or challenge["expires_at"] < now:
            return RedirectResponse(url="/verify-2fa", status_code=303)

        if challenge["status"] == "rejected":
            security.delete_session(conn, raw_token)
            resp = RedirectResponse(url="/login?msg=2fa_rejected", status_code=303)
            clear_session_cookie(resp)
            resp.delete_cookie(key=config.QR_VERIFIER_COOKIE_NAME, path="/")
            return resp

        if challenge["status"] != "approved":
            return RedirectResponse(url="/verify-2fa", status_code=303)

        cur = conn.execute(
            "UPDATE qr_challenges SET status = 'claimed' WHERE challenge_id = ? AND status = 'approved' AND approved_user_id = ?",
            (cid, session["user_id"]),
        )
        if cur.rowcount != 1:
            return RedirectResponse(url="/verify-2fa", status_code=303)

        new_session_token, _ = security.rotate_session_to_authenticated(
            conn,
            raw_token,
            user_id=session["user_id"],
            ip_address=ip,
            user_agent=ua,
        )
        database.log_audit_event(
            conn,
            user_id=session["user_id"],
            username=session["username"],
            event_type="LOGIN_2FA_SUCCESS",
            detail=f"2FA confirmed on mobile (IP: {challenge['mobile_ip']}); session rotated",
            ip_address=ip,
            user_agent=ua,
        )

    response = RedirectResponse(url="/dashboard", status_code=303)
    set_session_cookie(response, new_session_token, config.SESSION_TTL_SECONDS)
    response.delete_cookie(key=config.QR_VERIFIER_COOKIE_NAME, path="/")
    return response


@app.post("/2fa/rejected")
def twofa_rejected(request: Request, csrf_token: str = Form("")):
    raw_token = request.cookies.get(config.COOKIE_NAME)
    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if session and not security.verify_session_csrf(session, csrf_token):
            return HTMLResponse("Forbidden: Invalid CSRF token", status_code=403)
        if session:
            security.delete_session(conn, raw_token)

    resp = RedirectResponse(url="/login?msg=2fa_rejected", status_code=303)
    clear_session_cookie(resp)
    resp.delete_cookie(key=config.QR_VERIFIER_COOKIE_NAME, path="/")
    return resp


@app.post("/verify-2fa", response_class=HTMLResponse)
def verify_2fa_backup_submit(
    request: Request,
    backup_code: str = Form(""),
    csrf_token: str = Form(""),
):
    """Fallback single-use backup code verification if mobile phone is unavailable."""
    ip = get_client_ip(request)
    ua = get_user_agent(request)
    raw_token = request.cookies.get(config.COOKIE_NAME)

    error_msg: str | None = None
    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if not session:
            return RedirectResponse(url="/login?msg=session_expired", status_code=303)
        if session["stage"] == "authenticated":
            return RedirectResponse(url="/dashboard", status_code=303)
        if not security.verify_session_csrf(session, csrf_token):
            return HTMLResponse("Forbidden: Invalid CSRF token", status_code=403)

        retry_after = check_rate_limit(request, "2fa")
        if retry_after is not None:
            error_msg = f"ส่งคำขอถี่เกินไป กรุณารอ {retry_after} วินาที"
        elif not security.verify_and_consume_backup_code(conn, session["user_id"], backup_code):
            attempts = session["failed_2fa_attempts"] + 1
            if attempts >= config.MAX_FAILED_2FA:
                security.delete_session(conn, raw_token)
                resp = RedirectResponse(url="/login?msg=2fa_rejected", status_code=303)
                clear_session_cookie(resp)
                return resp
            conn.execute(
                "UPDATE sessions SET failed_2fa_attempts = ? WHERE token_hash = ?",
                (attempts, session["token_hash"]),
            )
            error_msg = f"รหัสสำรองไม่ถูกต้อง ({attempts}/{config.MAX_FAILED_2FA})"
        else:
            new_session_token, _ = security.rotate_session_to_authenticated(
                conn,
                raw_token,
                user_id=session["user_id"],
                ip_address=ip,
                user_agent=ua,
            )
            database.log_audit_event(
                conn,
                user_id=session["user_id"],
                username=session["username"],
                event_type="LOGIN_2FA_SUCCESS",
                detail="2FA verified via single-use backup code; session rotated",
                ip_address=ip,
                user_agent=ua,
            )

    if error_msg is not None:
        return verify_2fa_page(request, error=error_msg)

    response = RedirectResponse(url="/dashboard", status_code=303)
    set_session_cookie(response, new_session_token, config.SESSION_TTL_SECONDS)
    response.delete_cookie(key=config.QR_VERIFIER_COOKIE_NAME, path="/")
    return response


@app.get("/2fa/mobile", response_class=HTMLResponse)
def twofa_mobile_page(request: Request, cid: str = "", t: str = ""):
    with database.db_session() as conn:
        challenge = security.get_qr_challenge_for_mobile(conn, cid, t)
        if not challenge or challenge["status"] not in ("pending", "scanned") or not challenge["approved_user_id"]:
            return templates.TemplateResponse(
                request,
                "qr_approve.html",
                {"error": "QR Code นี้ไม่ถูกต้อง หมดอายุ หรือถูกใช้งานไปแล้ว", "success": None, "rejected": False},
                status_code=400,
            )

        user = conn.execute(
            "SELECT username FROM users WHERE id = ?",
            (challenge["approved_user_id"],),
        ).fetchone()
        if not user:
            return templates.TemplateResponse(
                request,
                "qr_approve.html",
                {"error": "ไม่พบบัญชีผู้ใช้", "success": None, "rejected": False},
                status_code=404,
            )

        if challenge["status"] == "pending":
            conn.execute(
                "UPDATE qr_challenges SET status = 'scanned', mobile_ip = ? WHERE challenge_id = ? AND status = 'pending'",
                (get_client_ip(request), cid),
            )

        return templates.TemplateResponse(
            request,
            "qr_approve.html",
            {
                "error": None,
                "success": None,
                "rejected": False,
                "cid": cid,
                "t": t,
                "csrf_token": security.generate_anon_csrf_token(),
                "username": user["username"],
                "match_code": challenge["match_code"],
                "desktop_ip": challenge["desktop_ip"],
                "desktop_ua": challenge["desktop_ua"],
            },
        )


@app.post("/2fa/mobile/approve", response_class=HTMLResponse)
def twofa_mobile_approve(
    request: Request,
    cid: str = Form(""),
    t: str = Form(""),
    csrf_token: str = Form(""),
):
    ip = get_client_ip(request)
    ua = get_user_agent(request)

    if not security.verify_anon_csrf_token(csrf_token):
        return HTMLResponse("Forbidden: Invalid CSRF token", status_code=403)

    retry_after = check_rate_limit(request, "2fa")
    if retry_after is not None:
        return templates.TemplateResponse(
            request,
            "qr_approve.html",
            {"error": f"ส่งคำขอถี่เกินไป กรุณารอ {retry_after} วินาที", "success": None, "rejected": False},
            status_code=429,
        )

    with database.db_session() as conn:
        challenge = security.get_qr_challenge_for_mobile(conn, cid, t)
        if not challenge or challenge["status"] not in ("pending", "scanned") or not challenge["approved_user_id"]:
            return templates.TemplateResponse(
                request,
                "qr_approve.html",
                {"error": "QR Code นี้หมดอายุหรือถูกดำเนินการไปแล้ว", "success": None, "rejected": False},
                status_code=400,
            )

        user = conn.execute(
            "SELECT id, username FROM users WHERE id = ?",
            (challenge["approved_user_id"],),
        ).fetchone()
        if not user:
            return templates.TemplateResponse(
                request,
                "qr_approve.html",
                {"error": "ไม่พบบัญชีผู้ใช้", "success": None, "rejected": False},
                status_code=404,
            )

        conn.execute(
            """
            UPDATE qr_challenges
            SET status = 'approved', mobile_ip = ?
            WHERE challenge_id = ? AND status IN ('pending', 'scanned')
            """,
            (ip, cid),
        )
        database.log_audit_event(
            conn,
            user_id=user["id"],
            username=user["username"],
            event_type="2FA_MOBILE_APPROVED",
            detail=f"Mobile confirmed 2FA login for desktop IP: {challenge['desktop_ip']}",
            ip_address=ip,
            user_agent=ua,
        )

    return templates.TemplateResponse(
        request,
        "qr_approve.html",
        {
            "error": None,
            "success": "ยืนยันสำเร็จ! หน้าจอคอมพิวเตอร์กำลังเข้าสู่ระบบอัตโนมัติ",
            "rejected": False,
            "username": user["username"],
        },
    )


@app.post("/2fa/mobile/reject", response_class=HTMLResponse)
def twofa_mobile_reject(
    request: Request,
    cid: str = Form(""),
    t: str = Form(""),
    csrf_token: str = Form(""),
):
    ip = get_client_ip(request)
    ua = get_user_agent(request)

    if not security.verify_anon_csrf_token(csrf_token):
        return HTMLResponse("Forbidden: Invalid CSRF token", status_code=403)

    with database.db_session() as conn:
        challenge = security.get_qr_challenge_for_mobile(conn, cid, t)
        username = ""
        if challenge and challenge["status"] in ("pending", "scanned") and challenge["approved_user_id"]:
            user = conn.execute(
                "SELECT id, username FROM users WHERE id = ?",
                (challenge["approved_user_id"],),
            ).fetchone()
            username = user["username"] if user else ""
            conn.execute(
                "UPDATE qr_challenges SET status = 'rejected', mobile_ip = ? WHERE challenge_id = ?",
                (ip, cid),
            )
            database.log_audit_event(
                conn,
                user_id=challenge["approved_user_id"],
                username=username,
                event_type="2FA_MOBILE_REJECTED",
                detail=f"Mobile rejected 2FA login for desktop IP: {challenge['desktop_ip']}",
                ip_address=ip,
                user_agent=ua,
            )

    return templates.TemplateResponse(
        request,
        "qr_approve.html",
        {
            "error": None,
            "success": None,
            "rejected": True,
            "username": username,
        },
    )


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request):
    raw_token = request.cookies.get(config.COOKIE_NAME)
    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if not session:
            return RedirectResponse(url="/login?msg=session_expired", status_code=303)
        if session["stage"] != "authenticated":
            return RedirectResponse(url="/verify-2fa", status_code=303)

        backup_remaining = conn.execute(
            "SELECT COUNT(*) AS cnt FROM backup_codes WHERE user_id = ? AND used_at IS NULL",
            (session["user_id"],),
        ).fetchone()["cnt"]
        active_sessions = conn.execute(
            "SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ? AND stage = 'authenticated' AND expires_at > ?",
            (session["user_id"], int(time.time())),
        ).fetchone()["cnt"]
        logs = conn.execute(
            """
            SELECT event_type, detail, ip_address, created_at
            FROM audit_logs
            WHERE user_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT 15
            """,
            (session["user_id"],),
        ).fetchall()

        return templates.TemplateResponse(
            request,
            "dashboard.html",
            {
                "username": session["username"],
                "email": session["email"],
                "csrf_token": session["csrf_token"],
                "backup_remaining": backup_remaining,
                "active_sessions": active_sessions,
                "session_ip": session["ip_address"],
                "session_expires_at": session["expires_at"],
                "logs": [dict(r) for r in logs],
            },
        )


@app.post("/regenerate-backup-codes", response_class=HTMLResponse)
def regenerate_backup_codes(request: Request, csrf_token: str = Form("")):
    ip = get_client_ip(request)
    ua = get_user_agent(request)
    raw_token = request.cookies.get(config.COOKIE_NAME)

    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if not session or session["stage"] != "authenticated":
            return RedirectResponse(url="/login?msg=session_expired", status_code=303)
        if not security.verify_session_csrf(session, csrf_token):
            return HTMLResponse("Forbidden: Invalid CSRF token", status_code=403)

        backup_codes = security.generate_backup_codes(conn, session["user_id"], count=6)
        database.log_audit_event(
            conn,
            user_id=session["user_id"],
            username=session["username"],
            event_type="BACKUP_CODES_REGENERATED",
            detail="Generated 6 new single-use backup codes",
            ip_address=ip,
            user_agent=ua,
        )

    return templates.TemplateResponse(
        request,
        "backup_codes.html",
        {"username": session["username"], "backup_codes": backup_codes, "next_url": "/dashboard"},
    )


@app.post("/logout")
def logout(request: Request, csrf_token: str = Form("")):
    ip = get_client_ip(request)
    ua = get_user_agent(request)
    raw_token = request.cookies.get(config.COOKIE_NAME)

    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if not session:
            resp = RedirectResponse(url="/login", status_code=303)
            clear_session_cookie(resp)
            return resp
        if not security.verify_session_csrf(session, csrf_token):
            return HTMLResponse("Forbidden: Invalid CSRF token", status_code=403)

        security.delete_session(conn, raw_token)
        database.log_audit_event(
            conn,
            user_id=session["user_id"],
            username=session["username"],
            event_type="LOGOUT",
            detail="User logged out",
            ip_address=ip,
            user_agent=ua,
        )

    resp = RedirectResponse(url="/login?msg=logged_out", status_code=303)
    clear_session_cookie(resp)
    return resp


@app.post("/logout-all")
def logout_all(request: Request, csrf_token: str = Form("")):
    ip = get_client_ip(request)
    ua = get_user_agent(request)
    raw_token = request.cookies.get(config.COOKIE_NAME)

    with database.db_session() as conn:
        session = security.get_active_session(conn, raw_token)
        if not session or session["stage"] != "authenticated":
            return RedirectResponse(url="/login?msg=session_expired", status_code=303)
        if not security.verify_session_csrf(session, csrf_token):
            return HTMLResponse("Forbidden: Invalid CSRF token", status_code=403)

        security.delete_all_user_sessions(conn, session["user_id"])
        database.log_audit_event(
            conn,
            user_id=session["user_id"],
            username=session["username"],
            event_type="LOGOUT_ALL_DEVICES",
            detail="All active sessions terminated by user",
            ip_address=ip,
            user_agent=ua,
        )

    resp = RedirectResponse(url="/login?msg=logged_out_all", status_code=303)
    clear_session_cookie(resp)
    return resp
