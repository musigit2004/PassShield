"""Authentication and Zero-Knowledge Key Exchange Blueprint."""

import base64
import binascii
import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import Blueprint, current_app, jsonify, request, session
from flask_wtf.csrf import generate_csrf
from db import db_cursor, log_audit_event
from routes import get_client_ip, utc_now_naive

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")
_ph = PasswordHasher()

_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
_FORBIDDEN_PLAINTEXT_KEYS = {
    "password",
    "master_password",
    "new_master_password",
    "vault_key",
    "recovery_key",
    "master_encryption_key",
    "plaintext",
}


def _normalize_email(raw_email: object) -> str | None:
    if not isinstance(raw_email, str):
        return None
    email = raw_email.strip().lower()
    if not email or len(email) > 255 or not _EMAIL_RE.match(email):
        return None
    return email


def _decode_b64_exact(value: object, expected_len: int | None = None, min_len: int = 1, max_len: int = 4096) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    if expected_len is not None and len(raw) != expected_len:
        return None
    if len(raw) < min_len or len(raw) > max_len:
        return None
    return raw


def _validate_kdf_spec(algorithm: object, params: object) -> dict | None:
    if not isinstance(params, dict):
        return None
    if algorithm == "argon2id":
        mem = params.get("memoryCost")
        time_cost = params.get("timeCost")
        parallelism = params.get("parallelism")
        hash_len = params.get("hashLength")
        if (
            isinstance(mem, int)
            and isinstance(time_cost, int)
            and isinstance(parallelism, int)
            and isinstance(hash_len, int)
            and 16384 <= mem <= 524288
            and 2 <= time_cost <= 20
            and 1 <= parallelism <= 8
            and hash_len == 32
        ):
            return {
                "memoryCost": mem,
                "timeCost": time_cost,
                "parallelism": parallelism,
                "hashLength": hash_len,
            }
        return None
    if algorithm == "pbkdf2-sha256":
        iterations = params.get("iterations")
        hash_len = params.get("hashLength")
        if (
            isinstance(iterations, int)
            and isinstance(hash_len, int)
            and 600000 <= iterations <= 5000000
            and hash_len == 32
        ):
            return {"iterations": iterations, "hashLength": hash_len}
        return None
    return None


def _has_forbidden_plaintext(data: dict) -> bool:
    return any(k in _FORBIDDEN_PLAINTEXT_KEYS for k in data.keys())


def _deterministic_dummy_bytes(purpose: str, email: str, length: int) -> str:
    secret = current_app.config["SECRET_KEY"]
    key_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    digest = hmac.new(key_bytes, f"{purpose}:{email}".encode("utf-8"), hashlib.sha256).digest()
    out = digest
    while len(out) < length:
        out += hashlib.sha256(out).digest()
    return base64.b64encode(out[:length]).decode("ascii")


@auth_bp.get("/csrf")
def get_csrf_token():
    """Return a fresh CSRF token for API requests."""
    return jsonify({"csrf_token": generate_csrf()}), 200


@auth_bp.get("/session")
def get_session_status():
    """Return current session identity if authenticated and active."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"authenticated": False}), 401

    with db_cursor() as cur:
        cur.execute("SELECT id, email, role, status FROM users WHERE id = %s", (user_id,))
        user = cur.fetchone()

    if not user or user["status"] != "active":
        session.clear()
        return jsonify({"authenticated": False}), 401

    return jsonify(
        {
            "authenticated": True,
            "user": {"id": user["id"], "email": user["email"], "role": user["role"]},
        }
    ), 200


@auth_bp.post("/register")
def register():
    """Register a new zero-knowledge student account."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    if _has_forbidden_plaintext(data):
        return jsonify({"error": "Plaintext secrets must never be sent to the server."}), 400

    email = _normalize_email(data.get("email"))
    if not email:
        return jsonify({"error": "A valid email address is required."}), 400

    auth_key_bytes = _decode_b64_exact(data.get("auth_key"), expected_len=32)
    if auth_key_bytes is None:
        return jsonify({"error": "Invalid Auth Key format."}), 400
    auth_key_b64 = data["auth_key"]

    kdf_algorithm = data.get("kdf_algorithm")
    kdf_params = _validate_kdf_spec(kdf_algorithm, data.get("kdf_params"))
    if not kdf_params:
        return jsonify({"error": "Invalid KDF algorithm or parameters."}), 400

    if _decode_b64_exact(data.get("kdf_salt"), expected_len=16) is None:
        return jsonify({"error": "Invalid KDF salt."}), 400
    if _decode_b64_exact(data.get("wrapped_vault_key_mp"), min_len=48, max_len=256) is None:
        return jsonify({"error": "Invalid wrapped vault key (MP)."}), 400
    if _decode_b64_exact(data.get("mp_wrap_iv"), expected_len=12) is None:
        return jsonify({"error": "Invalid MP wrap IV."}), 400
    if _decode_b64_exact(data.get("wrapped_vault_key_rk"), min_len=48, max_len=256) is None:
        return jsonify({"error": "Invalid wrapped vault key (RK)."}), 400
    if _decode_b64_exact(data.get("rk_salt"), expected_len=16) is None:
        return jsonify({"error": "Invalid recovery salt."}), 400
    if _decode_b64_exact(data.get("rk_wrap_iv"), expected_len=12) is None:
        return jsonify({"error": "Invalid recovery wrap IV."}), 400

    auth_key_hash = _ph.hash(auth_key_b64)
    kdf_params_json = json.dumps(kdf_params)

    with db_cursor(commit=True) as cur:
        cur.execute("SELECT id FROM users WHERE email = %s", (email,))
        if cur.fetchone():
            return jsonify({"error": "An account with this email already exists."}), 409

        cur.execute(
            """
            INSERT INTO users (
                email, role, status, auth_key_hash,
                kdf_algorithm, kdf_salt, kdf_params,
                wrapped_vault_key_mp, mp_wrap_iv,
                wrapped_vault_key_rk, rk_salt, rk_wrap_iv
            )
            VALUES (%s, 'student', 'active', %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                email,
                auth_key_hash,
                kdf_algorithm,
                data["kdf_salt"],
                kdf_params_json,
                data["wrapped_vault_key_mp"],
                data["mp_wrap_iv"],
                data["wrapped_vault_key_rk"],
                data["rk_salt"],
                data["rk_wrap_iv"],
            ),
        )
        new_user_id = cur.lastrowid

    log_audit_event(
        event_type="USER_REGISTERED",
        actor_user_id=new_user_id,
        target_email=email,
        details=f"Registered zero-knowledge student account (KDF: {kdf_algorithm}).",
        ip_address=get_client_ip(),
    )

    return jsonify({"message": "Registration successful. You may now sign in."}), 201


@auth_bp.post("/login-challenge")
def login_challenge():
    """Return KDF salt and parameters for an email without leaking account existence."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    email = _normalize_email(data.get("email"))
    if not email:
        return jsonify({"error": "Please enter a valid email address."}), 400

    with db_cursor() as cur:
        cur.execute(
            "SELECT kdf_algorithm, kdf_salt, kdf_params FROM users WHERE email = %s",
            (email,),
        )
        user = cur.fetchone()

    if not user:
        return jsonify(
            {
                "kdf_algorithm": "argon2id",
                "kdf_salt": _deterministic_dummy_bytes("kdf_salt", email, 16),
                "kdf_params": {
                    "memoryCost": 65536,
                    "timeCost": 3,
                    "parallelism": 1,
                    "hashLength": 32,
                },
            }
        ), 200

    params = user["kdf_params"]
    if isinstance(params, str):
        params = json.loads(params)

    return jsonify(
        {
            "kdf_algorithm": user["kdf_algorithm"],
            "kdf_salt": user["kdf_salt"],
            "kdf_params": params,
        }
    ), 200


@auth_bp.post("/login")
def login():
    """Verify client-derived Auth Key, enforce rate-limiting/deactivation, and start session."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    if _has_forbidden_plaintext(data):
        return jsonify({"error": "Plaintext Master Password must never be sent to the server."}), 400

    email = _normalize_email(data.get("email"))
    if not email:
        return jsonify({"error": "Invalid email or master password."}), 401

    if _decode_b64_exact(data.get("auth_key"), expected_len=32) is None:
        return jsonify({"error": "Invalid email or master password."}), 401
    auth_key_b64 = data["auth_key"]

    now = utc_now_naive()
    ip_addr = get_client_ip()

    with db_cursor() as cur:
        cur.execute(
            """
            SELECT id, email, role, status, auth_key_hash,
                   kdf_algorithm, kdf_salt, kdf_params,
                   wrapped_vault_key_mp, mp_wrap_iv,
                   failed_login_attempts, locked_until
            FROM users
            WHERE email = %s
            """,
            (email,),
        )
        user = cur.fetchone()

    if not user:
        log_audit_event(
            event_type="LOGIN_FAILED",
            actor_user_id=None,
            target_email=email,
            details="Failed login attempt for unrecognized email.",
            ip_address=ip_addr,
        )
        return jsonify({"error": "Invalid email or master password."}), 401

    locked_until = user["locked_until"]
    if isinstance(locked_until, str):
        locked_until = datetime.fromisoformat(locked_until)
    if locked_until and locked_until > now:
        log_audit_event(
            event_type="LOGIN_LOCKED_ATTEMPT",
            actor_user_id=user["id"],
            target_email=email,
            details="Attempted login while account is temporarily locked.",
            ip_address=ip_addr,
        )
        return jsonify(
            {
                "error": "Account temporarily locked due to too many failed attempts. Try again in 15 minutes."
            }
        ), 429

    # Verify Auth Key against server-side Argon2id hash
    verified = False
    try:
        verified = _ph.verify(user["auth_key_hash"], auth_key_b64)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        verified = False

    if not verified:
        max_attempts = current_app.config["MAX_FAILED_LOGIN_ATTEMPTS"]
        lockout_minutes = current_app.config["LOCKOUT_MINUTES"]
        # Reset counter if previous lockout already expired
        base_attempts = 0 if (locked_until and locked_until <= now) else int(user["failed_login_attempts"] or 0)
        new_attempts = base_attempts + 1

        if new_attempts >= max_attempts:
            new_locked_until = now + timedelta(minutes=lockout_minutes)
            with db_cursor(commit=True) as cur:
                cur.execute(
                    "UPDATE users SET failed_login_attempts = %s, locked_until = %s WHERE id = %s",
                    (new_attempts, new_locked_until, user["id"]),
                )
            log_audit_event(
                event_type="ACCOUNT_LOCKED",
                actor_user_id=user["id"],
                target_email=email,
                details=f"Account locked for {lockout_minutes} minutes after {new_attempts} failed login attempts.",
                ip_address=ip_addr,
            )
            return jsonify(
                {
                    "error": f"Too many failed login attempts. Account locked for {lockout_minutes} minutes."
                }
            ), 429

        with db_cursor(commit=True) as cur:
            cur.execute(
                "UPDATE users SET failed_login_attempts = %s, locked_until = NULL WHERE id = %s",
                (new_attempts, user["id"]),
            )
        log_audit_event(
            event_type="LOGIN_FAILED",
            actor_user_id=user["id"],
            target_email=email,
            details=f"Invalid Auth Key ({new_attempts}/{max_attempts} failed attempts).",
            ip_address=ip_addr,
        )
        return jsonify({"error": "Invalid email or master password."}), 401

    if user["status"] != "active":
        log_audit_event(
            event_type="LOGIN_BLOCKED_DEACTIVATED",
            actor_user_id=user["id"],
            target_email=email,
            details="Login blocked because account is deactivated.",
            ip_address=ip_addr,
        )
        return jsonify(
            {"error": "Your account has been deactivated. Please contact an administrator."}
        ), 403

    new_hash = user["auth_key_hash"]
    if _ph.check_needs_rehash(new_hash):
        new_hash = _ph.hash(auth_key_b64)

    with db_cursor(commit=True) as cur:
        cur.execute(
            """
            UPDATE users
            SET auth_key_hash = %s,
                failed_login_attempts = 0,
                locked_until = NULL,
                last_login_at = %s
            WHERE id = %s
            """,
            (new_hash, now, user["id"]),
        )

    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["email"] = user["email"]
    session["role"] = user["role"]
    session["last_activity"] = now.isoformat()

    log_audit_event(
        event_type="LOGIN_SUCCESS",
        actor_user_id=user["id"],
        target_email=email,
        details="Zero-knowledge authentication succeeded.",
        ip_address=ip_addr,
    )

    kdf_params = user["kdf_params"]
    if isinstance(kdf_params, str):
        kdf_params = json.loads(kdf_params)

    return jsonify(
        {
            "user": {
                "id": user["id"],
                "email": user["email"],
                "role": user["role"],
            },
            "wrapped_vault_key_mp": user["wrapped_vault_key_mp"],
            "mp_wrap_iv": user["mp_wrap_iv"],
            "kdf_algorithm": user["kdf_algorithm"],
            "kdf_salt": user["kdf_salt"],
            "kdf_params": kdf_params,
        }
    ), 200


@auth_bp.post("/logout")
def logout():
    """Destroy the server-side session."""
    user_id = session.get("user_id")
    email = session.get("email")
    if user_id:
        log_audit_event(
            event_type="LOGOUT",
            actor_user_id=user_id,
            target_email=email,
            details="User logged out.",
            ip_address=get_client_ip(),
        )
    session.clear()
    return jsonify({"message": "Logged out successfully."}), 200


@auth_bp.post("/recovery/challenge")
def recovery_challenge():
    """Return Recovery Key wrapped Vault Key material without leaking email existence."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    email = _normalize_email(data.get("email"))
    if not email:
        return jsonify({"error": "Please enter a valid email address."}), 400

    with db_cursor() as cur:
        cur.execute(
            """
            SELECT status, wrapped_vault_key_rk, rk_salt, rk_wrap_iv
            FROM users
            WHERE email = %s
            """,
            (email,),
        )
        user = cur.fetchone()

    if not user or user["status"] != "active":
        return jsonify(
            {
                "rk_salt": _deterministic_dummy_bytes("rk_salt", email, 16),
                "rk_wrap_iv": _deterministic_dummy_bytes("rk_iv", email, 12),
                "wrapped_vault_key_rk": _deterministic_dummy_bytes("rk_wrap", email, 48),
            }
        ), 200

    return jsonify(
        {
            "rk_salt": user["rk_salt"],
            "rk_wrap_iv": user["rk_wrap_iv"],
            "wrapped_vault_key_rk": user["wrapped_vault_key_rk"],
        }
    ), 200


@auth_bp.post("/recovery/reset")
def recovery_reset():
    """Update Auth Key and re-wrapped Vault Key after client-side Recovery Key unwrap."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    if _has_forbidden_plaintext(data):
        return jsonify({"error": "Plaintext secrets must never be sent to the server."}), 400

    email = _normalize_email(data.get("email"))
    if not email:
        return jsonify({"error": "A valid email address is required."}), 400

    if _decode_b64_exact(data.get("auth_key"), expected_len=32) is None:
        return jsonify({"error": "Invalid Auth Key format."}), 400

    kdf_algorithm = data.get("kdf_algorithm")
    kdf_params = _validate_kdf_spec(kdf_algorithm, data.get("kdf_params"))
    if not kdf_params:
        return jsonify({"error": "Invalid KDF algorithm or parameters."}), 400

    if _decode_b64_exact(data.get("kdf_salt"), expected_len=16) is None:
        return jsonify({"error": "Invalid KDF salt."}), 400
    if _decode_b64_exact(data.get("wrapped_vault_key_mp"), min_len=48, max_len=256) is None:
        return jsonify({"error": "Invalid wrapped vault key."}), 400
    if _decode_b64_exact(data.get("mp_wrap_iv"), expected_len=12) is None:
        return jsonify({"error": "Invalid MP wrap IV."}), 400

    ip_addr = get_client_ip()
    with db_cursor() as cur:
        cur.execute("SELECT id, status FROM users WHERE email = %s", (email,))
        user = cur.fetchone()

    if not user:
        return jsonify({"error": "Account not found."}), 404

    if user["status"] != "active":
        log_audit_event(
            event_type="RECOVERY_BLOCKED_DEACTIVATED",
            actor_user_id=user["id"],
            target_email=email,
            details="Recovery attempt blocked because account is deactivated.",
            ip_address=ip_addr,
        )
        return jsonify(
            {"error": "Your account has been deactivated. Please contact an administrator."}
        ), 403

    new_auth_key_hash = _ph.hash(data["auth_key"])
    with db_cursor(commit=True) as cur:
        cur.execute(
            """
            UPDATE users
            SET auth_key_hash = %s,
                kdf_algorithm = %s,
                kdf_salt = %s,
                kdf_params = %s,
                wrapped_vault_key_mp = %s,
                mp_wrap_iv = %s,
                failed_login_attempts = 0,
                locked_until = NULL
            WHERE id = %s
            """,
            (
                new_auth_key_hash,
                kdf_algorithm,
                data["kdf_salt"],
                json.dumps(kdf_params),
                data["wrapped_vault_key_mp"],
                data["mp_wrap_iv"],
                user["id"],
            ),
        )

    session.clear()
    log_audit_event(
        event_type="MASTER_PASSWORD_RESET",
        actor_user_id=user["id"],
        target_email=email,
        details="Master Password reset via client-side Recovery Key re-wrapping.",
        ip_address=ip_addr,
    )

    return jsonify(
        {"message": "Master Password successfully updated. Please sign in with your new Master Password."}
    ), 200
