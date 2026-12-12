"""HTML Page Rendering Blueprint."""

from flask import Blueprint, redirect, render_template, session, url_for
from routes import admin_required, login_required

pages_bp = Blueprint("pages", __name__)


@pages_bp.get("/")
def index():
    """Redirect authenticated users to their dashboard, otherwise login."""
    if session.get("user_id"):
        if session.get("role") == "admin":
            return redirect(url_for("pages.admin_page"))
        return redirect(url_for("pages.vault_page"))
    return redirect(url_for("pages.login_page"))


@pages_bp.get("/login")
def login_page():
    return render_template("login.html")


@pages_bp.get("/register")
def register_page():
    return render_template("register.html")


@pages_bp.get("/recovery")
def recovery_page():
    return render_template("recovery.html")


@pages_bp.get("/vault")
@login_required
def vault_page():
    if session.get("role") == "admin":
        return redirect(url_for("pages.admin_page"))
    return render_template("vault.html", user_email=session.get("email", ""))


@pages_bp.get("/admin")
@admin_required
def admin_page():
    return render_template("admin.html", user_email=session.get("email", ""))


@pages_bp.get("/lock")
def lock_page():
    return render_template("lock.html", user_email=session.get("email", ""))
