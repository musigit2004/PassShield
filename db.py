"""Database connection and parameterized query helpers for PassShield (MySQL)."""

from contextlib import contextmanager
from typing import Any, Generator
import certifi
from flask import current_app
import pymysql
import pymysql.cursors


def get_mysql_connection(app_config: dict[str, Any] | None = None):
    """Create a new PyMySQL connection using Flask app config."""
    cfg = app_config or current_app.config
    custom_factory = cfg.get("DB_CONNECTION_FACTORY")
    if custom_factory is not None:
        return custom_factory()

    connect_kwargs: dict[str, Any] = {
        "host": cfg["MYSQL_HOST"],
        "port": int(cfg["MYSQL_PORT"]),
        "user": cfg["MYSQL_USER"],
        "password": cfg["MYSQL_PASSWORD"],
        "database": cfg["MYSQL_DATABASE"],
        "charset": "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor,
        "autocommit": False,
    }
    if cfg.get("MYSQL_SSL"):
        connect_kwargs["ssl"] = {"ca": certifi.where()}

    return pymysql.connect(**connect_kwargs)


@contextmanager
def db_cursor(commit: bool = False) -> Generator[Any, None, None]:
    """Yield a parameterized DictCursor and safely manage commit/rollback/close."""
    conn = get_mysql_connection()
    cursor = conn.cursor()
    try:
        yield cursor
        if commit:
            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def log_audit_event(
    event_type: str,
    actor_user_id: int | None = None,
    target_email: str | None = None,
    details: str | None = None,
    ip_address: str | None = None,
) -> None:
    """Persist an audit log record using strictly parameterized SQL."""
    with db_cursor(commit=True) as cur:
        cur.execute(
            """
            INSERT INTO audit_logs (actor_user_id, event_type, target_email, details, ip_address)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (actor_user_id, event_type, target_email, details, ip_address),
        )
