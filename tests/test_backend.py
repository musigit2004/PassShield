"""Backend pytest suite covering Zero-Knowledge auth, RBAC, ownership, deactivation, rate-limiting, CSRF, and headers."""

import base64
import json
import re
from datetime import datetime, timedelta, timezone
import pytest
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from config import _get_env, _parse_bool, _parse_int
from db import db_cursor
from tests.conftest import b64_random, get_csrf_token
from werkzeug.middleware.proxy_fix import ProxyFix


def _derive_client_auth_key_from_challenge(master_password: str, challenge: dict) -> str:
    """Simulate client-side Argon2id/PBKDF2 + HKDF Auth Key derivation."""
    salt = base64.b64decode(challenge["kdf_salt"])
    params = challenge["kdf_params"]
    if challenge["kdf_algorithm"] == "argon2id":
        km = hash_secret_raw(
            secret=master_password.encode("utf-8"),
            salt=salt,
            time_cost=params["timeCost"],
            memory_cost=params["memoryCost"],
            parallelism=params["parallelism"],
            hash_len=params["hashLength"],
            type=Type.ID,
            version=0x13,
        )
    else:
        raise AssertionError("Unexpected KDF algorithm in test")

    auth_bytes = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"PassShield-AuthKey-v1",
    ).derive(km)
    return base64.b64encode(auth_bytes).decode("ascii")


def _register_student(
    client,
    email: str,
    auth_key_b64: str | None = None,
    csrf: str | None = None,
    base_url: str | None = None,
):
    csrf = csrf or get_csrf_token(client)
    auth_key = auth_key_b64 or b64_random(32)
    payload = {
        "email": email,
        "auth_key": auth_key,
        "kdf_algorithm": "argon2id",
        "kdf_salt": b64_random(16),
        "kdf_params": {
            "memoryCost": 65536,
            "timeCost": 3,
            "parallelism": 1,
            "hashLength": 32,
        },
        "wrapped_vault_key_mp": b64_random(48),
        "mp_wrap_iv": b64_random(12),
        "wrapped_vault_key_rk": b64_random(48),
        "rk_salt": b64_random(16),
        "rk_wrap_iv": b64_random(12),
    }
    resp = client.post(
        "/api/auth/register",
        json=payload,
        headers={"X-CSRFToken": csrf},
        base_url=base_url,
    )
    return resp, auth_key


def _login_user(client, email: str, auth_key_b64: str):
    csrf = get_csrf_token(client)
    return client.post(
        "/api/auth/login",
        json={"email": email, "auth_key": auth_key_b64},
        headers={"X-CSRFToken": csrf},
    )


def test_security_headers_and_strict_csp(client):
    resp = client.get("/login")
    assert resp.status_code == 200
    csp = resp.headers.get("Content-Security-Policy", "")
    assert "script-src 'self' 'wasm-unsafe-eval'" in csp
    assert "'unsafe-inline'" not in csp
    assert "frame-ancestors 'none'" in csp
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"


def test_environment_values_are_trimmed_and_malformed_values_rejected(monkeypatch):
    monkeypatch.setenv("PASSSHIELD_TEST_VALUE", "  value \r\n")
    assert _get_env("PASSSHIELD_TEST_VALUE") == "value"
    assert _parse_bool(" true \n") is True
    assert _parse_bool(" false \r") is False
    assert _parse_int(" 3306 \n", "MYSQL_PORT", 3306) == 3306

    with pytest.raises(ValueError, match="boolean environment value"):
        _parse_bool("sometimes")
    with pytest.raises(ValueError, match="MYSQL_PORT"):
        _parse_int("not-a-port", "MYSQL_PORT", 3306)


def test_registration_page_token_is_uncached_and_accepted(app):
    app.config["SESSION_COOKIE_SECURE"] = True
    client = app.test_client()
    base_url = "https://localhost"

    assert client.get("/", base_url=base_url).status_code == 302
    login_page = client.get("/login", base_url=base_url)
    assert login_page.status_code == 200
    cookie_header = login_page.headers.get("Set-Cookie", "")
    assert "Secure" in cookie_header
    assert "HttpOnly" in cookie_header
    assert "SameSite=Lax" in cookie_header

    page = client.get("/register", base_url=base_url)
    assert "no-store" in page.headers.get("Cache-Control", "")

    match = re.search(
        r'<meta name="csrf-token" content="([^"]+)"', page.get_data(as_text=True)
    )
    assert match
    response, _ = _register_student(
        client,
        "register-page-token@uni.edu",
        csrf=match.group(1),
        base_url=base_url,
    )
    assert response.status_code == 201
    assert isinstance(app.wsgi_app, ProxyFix)
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert app.config["WTF_CSRF_SSL_STRICT"] is False


def test_csrf_protection_rejects_missing_token(client):
    resp = client.post(
        "/api/auth/register",
        json={"email": "nocsrf@uni.edu"},
    )
    assert resp.status_code == 400
    assert "CSRF" in resp.get_json()["error"]


def test_rejects_plaintext_master_password_and_vault_fields(client):
    csrf = get_csrf_token(client)
    reg_resp = client.post(
        "/api/auth/register",
        json={
            "email": "bad@uni.edu",
            "master_password": "plaintext-must-fail",
            "auth_key": b64_random(32),
        },
        headers={"X-CSRFToken": csrf},
    )
    assert reg_resp.status_code == 400

    # Register legitimately, log in, then try sending plaintext title/password to vault
    _, auth_key = _register_student(client, "student1@uni.edu")
    assert _login_user(client, "student1@uni.edu", auth_key).status_code == 200
    csrf = get_csrf_token(client)
    vault_resp = client.post(
        "/api/vault/items",
        json={
            "title": "My Bank",
            "password": "secret",
            "ciphertext": b64_random(64),
            "salt": b64_random(16),
            "iv": b64_random(12),
            "format_version": 1,
        },
        headers={"X-CSRFToken": csrf},
    )
    assert vault_resp.status_code == 400


def test_admin_seeded_zero_knowledge_login(client):
    csrf = get_csrf_token(client)
    ch_resp = client.post(
        "/api/auth/login-challenge",
        json={"email": "admin@passshield.local"},
        headers={"X-CSRFToken": csrf},
    )
    assert ch_resp.status_code == 200
    challenge = ch_resp.get_json()
    auth_key = _derive_client_auth_key_from_challenge("AdminShield!2026#Secure", challenge)
    login_resp = _login_user(client, "admin@passshield.local", auth_key)
    assert login_resp.status_code == 200
    data = login_resp.get_json()
    assert data["user"]["role"] == "admin"
    assert "wrapped_vault_key_mp" in data

    # Verify HttpOnly and SameSite=Lax cookie flags
    cookies = login_resp.headers.getlist("Set-Cookie")
    assert any("HttpOnly" in c and "SameSite=Lax" in c for c in cookies)


def test_login_challenge_anti_enumeration_and_rate_limit_lockout(app, client):
    # Unknown email still gets valid-looking challenge without leaking nonexistence
    csrf = get_csrf_token(client)
    unknown_ch = client.post(
        "/api/auth/login-challenge",
        json={"email": "doesnotexist@uni.edu"},
        headers={"X-CSRFToken": csrf},
    )
    assert unknown_ch.status_code == 200
    assert unknown_ch.get_json()["kdf_algorithm"] == "argon2id"

    # Register student and test 5 failed attempts -> 15-min lockout + audit log
    reg_resp, real_auth_key = _register_student(client, "brute@uni.edu")
    assert reg_resp.status_code == 201

    wrong_key = b64_random(32)
    for idx in range(4):
        fail_resp = _login_user(client, "brute@uni.edu", wrong_key)
        assert fail_resp.status_code == 401
        assert fail_resp.get_json()["error"] == "Invalid email or master password."

    # 5th failed attempt triggers 429 lockout
    lock_resp = _login_user(client, "brute@uni.edu", wrong_key)
    assert lock_resp.status_code == 429

    # Even valid Auth Key is rejected while locked
    blocked_resp = _login_user(client, "brute@uni.edu", real_auth_key)
    assert blocked_resp.status_code == 429

    with app.app_context():
        with db_cursor() as cur:
            cur.execute(
                "SELECT event_type, target_email FROM audit_logs WHERE event_type = %s",
                ("ACCOUNT_LOCKED",),
            )
            row = cur.fetchone()
            assert row is not None
            assert row["target_email"] == "brute@uni.edu"


def test_vault_ownership_isolation_iv_uniqueness_and_zero_plaintext_in_db(app, client):
    # Student A registers, logs in, creates an encrypted item
    reg_a, key_a = _register_student(client, "alice@uni.edu")
    assert reg_a.status_code == 201
    assert _login_user(client, "alice@uni.edu", key_a).status_code == 200

    csrf = get_csrf_token(client)
    iv_1 = b64_random(12)
    salt_1 = b64_random(16)
    ct_1 = b64_random(96)
    create_resp = client.post(
        "/api/vault/items",
        json={"ciphertext": ct_1, "salt": salt_1, "iv": iv_1, "format_version": 1},
        headers={"X-CSRFToken": csrf},
    )
    assert create_resp.status_code == 201
    item_id = create_resp.get_json()["item"]["id"]

    # Reject IV reuse on PUT edit
    reuse_resp = client.put(
        f"/api/vault/items/{item_id}",
        json={"ciphertext": b64_random(96), "salt": b64_random(16), "iv": iv_1, "format_version": 1},
        headers={"X-CSRFToken": csrf},
    )
    assert reuse_resp.status_code == 400

    # Valid PUT with fresh IV and fresh salt succeeds
    update_resp = client.put(
        f"/api/vault/items/{item_id}",
        json={"ciphertext": b64_random(96), "salt": b64_random(16), "iv": b64_random(12), "format_version": 1},
        headers={"X-CSRFToken": csrf},
    )
    assert update_resp.status_code == 200

    # Log out Alice, register & log in Bob
    assert client.post("/api/auth/logout", headers={"X-CSRFToken": csrf}).status_code == 200
    reg_b, key_b = _register_student(client, "bob@uni.edu")
    assert reg_b.status_code == 201
    assert _login_user(client, "bob@uni.edu", key_b).status_code == 200
    csrf = get_csrf_token(client)

    # Bob cannot read, modify, or delete Alice's vault item
    assert client.get("/api/vault/items").get_json()["items"] == []
    assert client.get(f"/api/vault/items/{item_id}").status_code == 404
    assert (
        client.put(
            f"/api/vault/items/{item_id}",
            json={"ciphertext": b64_random(64), "salt": b64_random(16), "iv": b64_random(12), "format_version": 1},
            headers={"X-CSRFToken": csrf},
        ).status_code
        == 404
    )
    assert client.delete(f"/api/vault/items/{item_id}", headers={"X-CSRFToken": csrf}).status_code == 404

    # Verify DB schema and stored rows contain zero plaintext credential columns or values
    with app.app_context():
        with db_cursor() as cur:
            cur.execute("SELECT * FROM vault_items WHERE id = %s", (item_id,))
            row = cur.fetchone()
            assert set(row.keys()) == {
                "id",
                "user_id",
                "ciphertext",
                "salt",
                "iv",
                "format_version",
                "created_at",
                "updated_at",
            }


def test_rbac_deactivation_and_recovery_preservation(app, client):
    # Student registers and creates a vault item
    _, student_key = _register_student(client, "carol@uni.edu")
    assert _login_user(client, "carol@uni.edu", student_key).status_code == 200
    csrf = get_csrf_token(client)
    create_item = client.post(
        "/api/vault/items",
        json={"ciphertext": b64_random(80), "salt": b64_random(16), "iv": b64_random(12), "format_version": 1},
        headers={"X-CSRFToken": csrf},
    )
    assert create_item.status_code == 201

    # Student is forbidden from Admin endpoints & page (403)
    assert client.get("/api/admin/overview").status_code == 403
    assert client.get("/api/admin/audit-logs").status_code == 403
    assert client.get("/admin").status_code == 403
    assert (
        client.patch(
            "/api/admin/users/1/status",
            json={"status": "deactivated"},
            headers={"X-CSRFToken": csrf},
        ).status_code
        == 403
    )

    client.post("/api/auth/logout", headers={"X-CSRFToken": csrf})

    # Admin logs in via zero-knowledge flow
    csrf = get_csrf_token(client)
    ch = client.post(
        "/api/auth/login-challenge",
        json={"email": "admin@passshield.local"},
        headers={"X-CSRFToken": csrf},
    ).get_json()
    admin_key = _derive_client_auth_key_from_challenge("AdminShield!2026#Secure", ch)
    assert _login_user(client, "admin@passshield.local", admin_key).status_code == 200

    overview = client.get("/api/admin/overview").get_json()
    assert overview["stats"]["total_users"] == 2
    assert overview["stats"]["total_vault_items"] == 1
    # Verify admin overview never exposes auth_key_hash or wrapped keys
    for u in overview["users"]:
        assert "auth_key_hash" not in u
        assert "wrapped_vault_key_mp" not in u

    carol = next(u for u in overview["users"] if u["email"] == "carol@uni.edu")

    # Deactivate Carol
    csrf = get_csrf_token(client)
    deact = client.patch(
        f"/api/admin/users/{carol['id']}/status",
        json={"status": "deactivated"},
        headers={"X-CSRFToken": csrf},
    )
    assert deact.status_code == 200
    assert deact.get_json()["user"]["status"] == "deactivated"

    # Admin cannot deactivate self
    admin_user = next(u for u in overview["users"] if u["role"] == "admin")
    self_deact = client.patch(
        f"/api/admin/users/{admin_user['id']}/status",
        json={"status": "deactivated"},
        headers={"X-CSRFToken": csrf},
    )
    assert self_deact.status_code == 400

    client.post("/api/auth/logout", headers={"X-CSRFToken": csrf})

    # Carol cannot log in while deactivated
    blocked_login = _login_user(client, "carol@uni.edu", student_key)
    assert blocked_login.status_code == 403

    # Reactivate Carol as Admin
    csrf = get_csrf_token(client)
    assert _login_user(client, "admin@passshield.local", admin_key).status_code == 200
    csrf = get_csrf_token(client)
    react = client.patch(
        f"/api/admin/users/{carol['id']}/status",
        json={"status": "active"},
        headers={"X-CSRFToken": csrf},
    )
    assert react.status_code == 200
    client.post("/api/auth/logout", headers={"X-CSRFToken": csrf})

    # Carol performs client-side recovery reset -> vault item remains intact
    csrf = get_csrf_token(client)
    new_key = b64_random(32)
    reset_resp = client.post(
        "/api/auth/recovery/reset",
        json={
            "email": "carol@uni.edu",
            "auth_key": new_key,
            "kdf_algorithm": "argon2id",
            "kdf_salt": b64_random(16),
            "kdf_params": {"memoryCost": 65536, "timeCost": 3, "parallelism": 1, "hashLength": 32},
            "wrapped_vault_key_mp": b64_random(48),
            "mp_wrap_iv": b64_random(12),
        },
        headers={"X-CSRFToken": csrf},
    )
    assert reset_resp.status_code == 200

    # Old auth key fails, new auth key succeeds, vault item preserved
    assert _login_user(client, "carol@uni.edu", student_key).status_code == 401
    assert _login_user(client, "carol@uni.edu", new_key).status_code == 200
    assert len(client.get("/api/vault/items").get_json()["items"]) == 1


def test_session_expires_after_30_minutes_inactivity(client):
    _, student_key = _register_student(client, "timeout@uni.edu")
    assert _login_user(client, "timeout@uni.edu", student_key).status_code == 200

    with client.session_transaction() as sess:
        expired_time = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=31)
        sess["last_activity"] = expired_time.isoformat()

    resp = client.get("/api/vault/items")
    assert resp.status_code == 401
    assert "expired" in resp.get_json()["error"].lower()


def test_vercel_wsgi_entrypoint_and_static_wasm_serving():
    import app as app_module

    assert hasattr(app_module, "app")
    wsgi_client = app_module.app.test_client()

    wasm_resp = wsgi_client.get("/static/vendor/argon2.wasm")
    assert wasm_resp.status_code == 200
    assert "script-src 'self' 'wasm-unsafe-eval'" in wasm_resp.headers.get(
        "Content-Security-Policy", ""
    )

    js_resp = wsgi_client.get("/static/vendor/argon2-bundled.min.js")
    assert js_resp.status_code == 200


def test_mysql_ssl_toggle_uses_certifi(monkeypatch):
    import certifi
    import pymysql
    import db as db_module

    captured_calls = []

    def fake_connect(**kwargs):
        captured_calls.append(kwargs)
        return object()

    monkeypatch.setattr(pymysql, "connect", fake_connect)

    base_cfg = {
        "MYSQL_HOST": "127.0.0.1",
        "MYSQL_PORT": 3306,
        "MYSQL_USER": "user",
        "MYSQL_PASSWORD": "pw",
        "MYSQL_DATABASE": "passshield",
        "MYSQL_SSL": False,
    }
    db_module.get_mysql_connection(base_cfg)
    assert "ssl" not in captured_calls[-1]

    ssl_cfg = {
        **base_cfg,
        "MYSQL_HOST": "gateway01.us-east-1.prod.aws.tidbcloud.com",
        "MYSQL_PORT": 4000,
        "MYSQL_SSL": True,
    }
    db_module.get_mysql_connection(ssl_cfg)
    assert captured_calls[-1]["ssl"] == {"ca": certifi.where()}

