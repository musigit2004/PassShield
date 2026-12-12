"""PassShield Flask application factory and security middleware."""

from datetime import datetime, timedelta
from pathlib import Path
from flask import Flask, jsonify, redirect, request, session, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix
from config import Config
from routes import utc_now_naive
from routes.admin import admin_bp
from routes.auth import auth_bp
from routes.pages import pages_bp
from routes.vault import vault_bp

csrf = CSRFProtect()


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the PassShield Flask application."""
    app = Flask(__name__)
    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    csrf.init_app(app)

    app.register_blueprint(pages_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(vault_bp)
    app.register_blueprint(admin_bp)

    @app.before_request
    def enforce_session_inactivity_timeout():
        """Expire authenticated sessions after 30 minutes of inactivity."""
        if request.path.startswith("/static/"):
            return None

        user_id = session.get("user_id")
        if not user_id:
            return None

        now = utc_now_naive()
        timeout = timedelta(minutes=app.config["SESSION_INACTIVITY_MINUTES"])
        last_raw = session.get("last_activity")
        expired = False
        if not last_raw:
            expired = True
        else:
            try:
                last_dt = datetime.fromisoformat(last_raw)
                if now - last_dt > timeout:
                    expired = True
            except ValueError:
                expired = True

        if expired:
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"error": "Session expired due to inactivity. Please sign in again."}), 401
            if request.path not in {"/login", "/register", "/recovery", "/lock"}:
                return redirect(url_for("pages.login_page"))
            return None

        session["last_activity"] = now.isoformat()
        return None

    @app.after_request
    def apply_security_headers(response):
        """Apply strict CSP, anti-clickjacking, anti-MIME-sniffing, and cache headers."""
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'wasm-unsafe-eval'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": f"CSRF validation failed: {err.description}"}), 400
        return jsonify({"error": "CSRF validation failed. Please reload the page."}), 400

    @app.errorhandler(404)
    def handle_not_found(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Resource not found."}), 404
        return redirect(url_for("pages.login_page"))

    return app


app = create_app()


if __name__ == "__main__":
    ssl_ctx = None
    if app.config["ENABLE_HTTPS"]:
        cert = Path(app.config["SSL_CERT_PATH"])
        key = Path(app.config["SSL_KEY_PATH"])
        if not cert.exists() or not key.exists():
            raise FileNotFoundError(
                f"ENABLE_HTTPS=true requires certificate and key at {cert} and {key}. "
                "See README.md for self-signed certificate generation."
            )
        ssl_ctx = (str(cert), str(key))

    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=app.config["FLASK_ENV"] == "development",
        ssl_context=ssl_ctx,
    )
