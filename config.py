"""Application configuration for PassShield."""

import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()


def _get_env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return default if value is None else value.strip()


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError("Expected a boolean environment value.")


def _parse_int(value: str | None, name: str, default: int) -> int:
    if value is None:
        return default
    try:
        return int(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be a valid integer.") from exc


_flask_env = _get_env("FLASK_ENV", "development") or "development"
_is_vercel = (_get_env("VERCEL", "") or "").lower() in {"1", "true"}
_is_production = _flask_env.lower() == "production" or _is_vercel
_secret_key = _get_env("SECRET_KEY", "") or ""
_csrf_secret_key = _get_env("WTF_CSRF_SECRET_KEY", "") or ""

if not _secret_key and _is_production:
    raise RuntimeError("SECRET_KEY must be configured for production deployments.")

_secret_key = _secret_key or os.urandom(32)


class Config:
    """Base Flask configuration loaded from environment variables."""

    SECRET_KEY = _secret_key
    FLASK_ENV = _flask_env

    # Session & Cookie Security
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    SESSION_REFRESH_EACH_REQUEST = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _parse_bool(
        _get_env("SESSION_COOKIE_SECURE"), _is_production
    )
    SESSION_COOKIE_NAME = "passshield_session"

    # CSRF Protection
    WTF_CSRF_ENABLED = _parse_bool(_get_env("WTF_CSRF_ENABLED"), True)
    WTF_CSRF_SECRET_KEY = _csrf_secret_key or _secret_key
    WTF_CSRF_SSL_STRICT = False
    WTF_CSRF_TIME_LIMIT = 3600
    WTF_CSRF_HEADERS = ["X-CSRFToken", "X-CSRF-Token"]

    # Request size cap (2 MB)
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024

    # MySQL Database
    MYSQL_HOST = _get_env("MYSQL_HOST", "127.0.0.1")
    MYSQL_PORT = _parse_int(_get_env("MYSQL_PORT"), "MYSQL_PORT", 3306)
    MYSQL_USER = _get_env("MYSQL_USER", "passshield_user")
    MYSQL_PASSWORD = _get_env("MYSQL_PASSWORD", "")
    MYSQL_DATABASE = _get_env("MYSQL_DATABASE", "passshield")
    MYSQL_SSL = _parse_bool(_get_env("MYSQL_SSL"), False)

    # Security Policy Constants
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    LOCKOUT_MINUTES = 15
    SESSION_INACTIVITY_MINUTES = 30

    # Local HTTPS Option
    ENABLE_HTTPS = _parse_bool(_get_env("ENABLE_HTTPS"), False)
    SSL_CERT_PATH = _get_env("SSL_CERT_PATH", "certs/cert.pem")
    SSL_KEY_PATH = _get_env("SSL_KEY_PATH", "certs/key.pem")
    HOST = _get_env("HOST", "127.0.0.1")
    PORT = _parse_int(_get_env("PORT"), "PORT", 5000)

    # Default Admin Seed Credentials (used only by init_db.py)
    DEFAULT_ADMIN_EMAIL = _get_env("DEFAULT_ADMIN_EMAIL", "admin@passshield.local")
    DEFAULT_ADMIN_PASSWORD = _get_env("DEFAULT_ADMIN_PASSWORD", "AdminShield!2026#Secure")
