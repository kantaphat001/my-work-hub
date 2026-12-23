import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config, security
from app.main import app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_auth.db"
    monkeypatch.setattr(config, "DB_PATH", db_file)
    monkeypatch.setattr(config, "RATE_LIMIT_MAX_REQUESTS", 100)
    security.ip_rate_limiter.reset()
    security.ip_rate_limiter.max_requests = 100
    with TestClient(app) as c:
        yield c


def extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "CSRF token not found in HTML"
    return match.group(1)


def extract_backup_codes(html: str) -> list[str]:
    return re.findall(r'class="code-chip">([A-Z0-9]{4}-[A-Z0-9]{4})<', html)


def test_security_headers_present(client: TestClient):
    res = client.get("/login")
    assert res.status_code == 200
    assert res.headers["X-Frame-Options"] == "DENY"
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in res.headers["Content-Security-Policy"]
    assert "no-store" in res.headers["Cache-Control"]


def test_weak_password_rejected_on_register(client: TestClient):
    reg_page = client.get("/register")
    csrf = extract_csrf(reg_page.text)
    res = client.post(
        "/register",
        data={
            "username": "alice",
            "email": "alice@example.com",
            "password": "weak",
            "confirm_password": "weak",
            "csrf_token": csrf,
        },
    )
    assert res.status_code == 400
    assert "10" in res.text


def test_csrf_protection_blocks_forged_login(client: TestClient):
    res = client.post(
        "/login",
        data={
            "username": "demo",
            "password": "Demo@Secure2026!",
            "csrf_token": "forged.token.value",
        },
    )
    assert res.status_code == 403


def test_register_login_and_mobile_2fa_confirmation_flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "mobile_2fa.db"
    monkeypatch.setattr(config, "DB_PATH", db_file)
    monkeypatch.setattr(config, "RATE_LIMIT_MAX_REQUESTS", 100)
    security.ip_rate_limiter.reset()
    security.ip_rate_limiter.max_requests = 100

    captured_urls: list[str] = []
    orig_builder = security.build_qr_image_data_uri

    def spy_qr_builder(payload: str) -> str:
        captured_urls.append(payload)
        return orig_builder(payload)

    monkeypatch.setattr(security, "build_qr_image_data_uri", spy_qr_builder)

    with TestClient(app) as desktop, TestClient(app) as mobile, TestClient(app) as attacker:
        # 1. Website registration
        reg_csrf = extract_csrf(desktop.get("/register").text)
        reg_res = desktop.post(
            "/register",
            data={
                "username": "alice_web",
                "email": "alice@example.com",
                "password": "Strong@Password99",
                "confirm_password": "Strong@Password99",
                "csrf_token": reg_csrf,
            },
            follow_redirects=False,
        )
        assert reg_res.status_code == 303
        assert reg_res.headers["location"] == "/login?msg=registered"

        # 2. Website login (Stage 1)
        login_csrf = extract_csrf(desktop.get("/login").text)
        login_res = desktop.post(
            "/login",
            data={
                "username": "alice_web",
                "password": "Strong@Password99",
                "csrf_token": login_csrf,
            },
            follow_redirects=False,
        )
        assert login_res.status_code == 303
        assert login_res.headers["location"] == "/verify-2fa"
        pre_2fa_cookie = login_res.cookies.get(config.COOKIE_NAME)
        assert pre_2fa_cookie

        # Cannot bypass 2FA to reach /dashboard
        assert desktop.get("/dashboard", follow_redirects=False).headers["location"] == "/verify-2fa"

        # 3. Desktop opens /verify-2fa (shows mobile QR code)
        v2fa_page = desktop.get("/verify-2fa")
        assert v2fa_page.status_code == 200
        v2fa_csrf = extract_csrf(v2fa_page.text)
        cid = re.search(r'data-cid="([^"]+)"', v2fa_page.text).group(1)
        assert captured_urls
        mobile_path = "/" + captured_urls[-1].split("/", 3)[3]

        assert desktop.get(f"/2fa/status?cid={cid}").json()["status"] == "pending"
        # Attacker without pre_2fa session cannot poll status
        assert attacker.get(f"/2fa/status?cid={cid}").status_code == 401

        # 4. Mobile scans QR -> opens confirmation page -> status becomes 'scanned'
        mobile_page = mobile.get(mobile_path)
        assert mobile_page.status_code == 200
        assert "alice_web" in mobile_page.text
        assert desktop.get(f"/2fa/status?cid={cid}").json()["status"] == "scanned"

        # 5. Mobile taps "ยืนยันเข้าสู่ระบบ"
        m_csrf = extract_csrf(mobile_page.text)
        t_val = re.search(r'name="t"\s+value="([^"]+)"', mobile_page.text).group(1)
        approve_res = mobile.post(
            "/2fa/mobile/approve",
            data={"cid": cid, "t": t_val, "csrf_token": m_csrf},
        )
        assert approve_res.status_code == 200
        assert desktop.get(f"/2fa/status?cid={cid}").json()["status"] == "approved"

        # 6. Desktop completes 2FA -> session rotated -> enters /dashboard
        complete_res = desktop.post(
            "/2fa/complete",
            data={"cid": cid, "csrf_token": v2fa_csrf},
            follow_redirects=False,
        )
        assert complete_res.status_code == 303
        assert complete_res.headers["location"] == "/dashboard"

        authed_cookie = complete_res.cookies.get(config.COOKIE_NAME)
        assert authed_cookie and authed_cookie != pre_2fa_cookie

        dash_res = desktop.get("/dashboard")
        assert dash_res.status_code == 200
        assert "alice_web" in dash_res.text
        assert "LOGIN_2FA_SUCCESS" in dash_res.text


def test_mobile_2fa_rejection_terminates_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "mobile_reject.db"
    monkeypatch.setattr(config, "DB_PATH", db_file)
    monkeypatch.setattr(config, "RATE_LIMIT_MAX_REQUESTS", 100)
    security.ip_rate_limiter.reset()
    security.ip_rate_limiter.max_requests = 100

    captured_urls: list[str] = []
    orig_builder = security.build_qr_image_data_uri

    def spy_qr_builder(payload: str) -> str:
        captured_urls.append(payload)
        return orig_builder(payload)

    monkeypatch.setattr(security, "build_qr_image_data_uri", spy_qr_builder)

    with TestClient(app) as desktop, TestClient(app) as mobile:
        login_csrf = extract_csrf(desktop.get("/login").text)
        desktop.post(
            "/login",
            data={"username": "demo", "password": "Demo@Secure2026!", "csrf_token": login_csrf},
        )
        v2fa_page = desktop.get("/verify-2fa")
        v2fa_csrf = extract_csrf(v2fa_page.text)
        cid = re.search(r'data-cid="([^"]+)"', v2fa_page.text).group(1)
        mobile_path = "/" + captured_urls[-1].split("/", 3)[3]

        mobile_page = mobile.get(mobile_path)
        m_csrf = extract_csrf(mobile_page.text)
        t_val = re.search(r'name="t"\s+value="([^"]+)"', mobile_page.text).group(1)
        rej = mobile.post("/2fa/mobile/reject", data={"cid": cid, "t": t_val, "csrf_token": m_csrf})
        assert rej.status_code == 200
        assert desktop.get(f"/2fa/status?cid={cid}").json()["status"] == "rejected"

        complete_res = desktop.post(
            "/2fa/complete",
            data={"cid": cid, "csrf_token": v2fa_csrf},
            follow_redirects=False,
        )
        assert complete_res.headers["location"] == "/login?msg=2fa_rejected"


def test_backup_code_single_use_fallback(client: TestClient):
    # Login via mobile-approve on first pass or register; let's test using sqlite-less API flow?
    # Actually we can spy QR URL to approve first login, get backup codes on dashboard, then test single-use!
    from app import database

    login_csrf = extract_csrf(client.get("/login").text)
    client.post(
        "/login",
        data={"username": "demo", "password": "Demo@Secure2026!", "csrf_token": login_csrf},
    )
    # Grab a valid backup code via DB? Wait, backup codes are hashed; let's approve once or generate in DB?
    # Better: use spy_qr_builder or check backup code regeneration after mobile approval!
    # Wait: let's insert a known backup code for demo or approve via mobile in this test!
    with database.db_session() as conn:
        user = conn.execute("SELECT id FROM users WHERE username = 'demo'").fetchone()
        codes = security.generate_backup_codes(conn, user["id"], count=6)

    v2fa_csrf = extract_csrf(client.get("/verify-2fa").text)
    ok_res = client.post(
        "/verify-2fa",
        data={"backup_code": codes[0], "csrf_token": v2fa_csrf},
        follow_redirects=False,
    )
    assert ok_res.status_code == 303
    assert ok_res.headers["location"] == "/dashboard"

    # Log out and verify the same backup code cannot be reused
    dash = client.get("/dashboard")
    client.post("/logout", data={"csrf_token": extract_csrf(dash.text)})
    l2_csrf = extract_csrf(client.get("/login").text)
    client.post(
        "/login",
        data={"username": "demo", "password": "Demo@Secure2026!", "csrf_token": l2_csrf},
    )
    v2_csrf = extract_csrf(client.get("/verify-2fa").text)
    reuse_res = client.post("/verify-2fa", data={"backup_code": codes[0], "csrf_token": v2_csrf})
    assert reuse_res.status_code == 200
    assert "ไม่ถูกต้อง" in reuse_res.text


def test_account_lockout_after_failed_logins(client: TestClient):
    for _ in range(config.MAX_FAILED_LOGINS - 1):
        csrf = extract_csrf(client.get("/login").text)
        res = client.post(
            "/login",
            data={"username": "demo", "password": "WrongPassword!1", "csrf_token": csrf},
        )
        assert res.status_code == 401

    csrf = extract_csrf(client.get("/login").text)
    lock_res = client.post(
        "/login",
        data={"username": "demo", "password": "WrongPassword!1", "csrf_token": csrf},
    )
    assert lock_res.status_code == 423

    csrf = extract_csrf(client.get("/login").text)
    blocked_res = client.post(
        "/login",
        data={"username": "demo", "password": "Demo@Secure2026!", "csrf_token": csrf},
    )
    assert blocked_res.status_code == 423


def test_rate_limiter_blocks_burst(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(security.ip_rate_limiter, "max_requests", 3)
    security.ip_rate_limiter.reset()

    for _ in range(3):
        csrf = extract_csrf(client.get("/login").text)
        res = client.post(
            "/login",
            data={"username": "nobody", "password": "WrongPassword!1", "csrf_token": csrf},
        )
        assert res.status_code == 401

    csrf = extract_csrf(client.get("/login").text)
    res_429 = client.post(
        "/login",
        data={"username": "nobody", "password": "WrongPassword!1", "csrf_token": csrf},
    )
    assert res_429.status_code == 429
