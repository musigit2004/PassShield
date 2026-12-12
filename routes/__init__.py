"""Flask Blueprints and shared auth/validation helpers for PassShield."""

from datetime import datetime, timezone
from functools import wraps
from flask import jsonify, redirect, request, session, url_for
from db import db_cursor


def utc_now_naive() -> datetime:
    """Return current UTC datetime without tzinfo for MySQL DATETIME comparison."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_client_ip() -> str:
    """Return client IP address from the socket connection."""
    return (request.remote_addr or "unknown")[:45]


def login_required(view_func):
    """Require an authenticated, active user session."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("pages.login_page"))

        with db_cursor() as cur:
            cur.execute(
                "SELECT id, email, role, status FROM users WHERE id = %s",
                (user_id,),
            )
            user = cur.fetchone()

        if not user or user["status"] != "active":
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"error": "Account is unavailable or deactivated."}), 403
            return redirect(url_for("pages.login_page"))

        session["role"] = user["role"]
        session["email"] = user["email"]
        return view_func(*args, **kwargs)

    return wrapped


def admin_required(view_func):
    """Require an authenticated, active admin user session."""

    @wraps(view_func)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            if request.path.startswith("/api/"):
                return jsonify({"error": "Forbidden: Administrator privileges required."}), 403
            return jsonify({"error": "Forbidden: Administrator privileges required."}), 403
        return view_func(*args, **kwargs)

    return wrapped
