"""Application configuration for PassShield."""

import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Base Flask configuration loaded from environment variables."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32)
    FLASK_ENV = os.environ.get("FLASK_ENV", "development")

    # Session & Cookie Security
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    SESSION_REFRESH_EACH_REQUEST = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _parse_bool(os.environ.get("SESSION_COOKIE_SECURE"), False)
    SESSION_COOKIE_NAME = "passshield_session"

    # CSRF Protection
    WTF_CSRF_ENABLED = _parse_bool(os.environ.get("WTF_CSRF_ENABLED"), True)
    WTF_CSRF_TIME_LIMIT = 3600
    WTF_CSRF_HEADERS = ["X-CSRFToken", "X-CSRF-Token"]

    # Request size cap (2 MB)
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024

    # MySQL Database
    MYSQL_HOST = os.environ.get("MYSQL_HOST", "127.0.0.1")
    MYSQL_PORT = int(os.environ.get("MYSQL_PORT", "3306"))
    MYSQL_USER = os.environ.get("MYSQL_USER", "passshield_user")
    MYSQL_PASSWORD = os.environ.get("MYSQL_PASSWORD", "")
    MYSQL_DATABASE = os.environ.get("MYSQL_DATABASE", "passshield")
    MYSQL_SSL = _parse_bool(os.environ.get("MYSQL_SSL"), False)

    # Security Policy Constants
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    LOCKOUT_MINUTES = 15
    SESSION_INACTIVITY_MINUTES = 30

    # Local HTTPS Option
    ENABLE_HTTPS = _parse_bool(os.environ.get("ENABLE_HTTPS"), False)
    SSL_CERT_PATH = os.environ.get("SSL_CERT_PATH", "certs/cert.pem")
    SSL_KEY_PATH = os.environ.get("SSL_KEY_PATH", "certs/key.pem")
    HOST = os.environ.get("HOST", "127.0.0.1")
    PORT = int(os.environ.get("PORT", "5000"))

    # Default Admin Seed Credentials (used only by init_db.py)
    DEFAULT_ADMIN_EMAIL = os.environ.get("DEFAULT_ADMIN_EMAIL", "admin@passshield.local")
    DEFAULT_ADMIN_PASSWORD = os.environ.get("DEFAULT_ADMIN_PASSWORD", "AdminShield!2026#Secure")
