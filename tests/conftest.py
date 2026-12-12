"""Pytest fixtures for PassShield backend security and functional tests."""

import base64
from datetime import datetime
import os
import re
import sqlite3
from pathlib import Path
import pytest
from app import create_app
from init_db import build_zero_knowledge_user_record


class _SQLiteCompatCursor:
    """Wrap sqlite3.Cursor to mimic PyMySQL DictCursor (%s placeholders & dict rows)."""

    def __init__(self, raw_cursor: sqlite3.Cursor):
        self._cur = raw_cursor

    def execute(self, query: str, params=None):
        sqlite_query = query.replace("%s", "?")
        if params is None:
            self._cur.execute(sqlite_query)
        else:
            normalized = tuple(
                p.isoformat(sep=" ") if isinstance(p, datetime) else p
                for p in params
            )
            self._cur.execute(sqlite_query, normalized)

    def fetchone(self):
        row = self._cur.fetchone()
        return dict(row) if row is not None else None

    def fetchall(self):
        return [dict(r) for r in self._cur.fetchall()]

    @property
    def lastrowid(self):
        return self._cur.lastrowid

    @property
    def rowcount(self):
        return self._cur.rowcount

    def close(self):
        self._cur.close()


class _SQLiteCompatConnection:
    """Wrap sqlite3.Connection to mimic PyMySQL connection semantics for tests."""

    def __init__(self, db_path: str):
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")

    def cursor(self):
        return _SQLiteCompatCursor(self._conn.cursor())

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


def _mysql_schema_to_sqlite(mysql_sql: str) -> str:
    """Convert database/schema.sql DDL cleanly into SQLite DDL for local unit testing."""
    # Remove single-line SQL comments
    lines = [ln for ln in mysql_sql.splitlines() if not ln.strip().startswith("--")]
    sql = "\n".join(lines)

    # Remove MySQL table options
    sql = re.sub(r"\)\s*ENGINE=InnoDB[^;]*;", ");", sql, flags=re.IGNORECASE)
    # Replace BIGINT UNSIGNED AUTO_INCREMENT -> INTEGER PRIMARY KEY AUTOINCREMENT
    sql = re.sub(
        r"id\s+BIGINT\s+UNSIGNED\s+NOT\s+NULL\s+AUTO_INCREMENT",
        "id INTEGER PRIMARY KEY AUTOINCREMENT",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(r"BIGINT\s+UNSIGNED", "INTEGER", sql, flags=re.IGNORECASE)
    sql = re.sub(r"INT\s+UNSIGNED", "INTEGER", sql, flags=re.IGNORECASE)
    sql = re.sub(r"ENUM\([^)]+\)", "TEXT", sql, flags=re.IGNORECASE)
    sql = re.sub(r"JSON\s+NOT\s+NULL", "TEXT NOT NULL", sql, flags=re.IGNORECASE)
    sql = re.sub(r"LONGTEXT", "TEXT", sql, flags=re.IGNORECASE)
    sql = re.sub(r"ON\s+UPDATE\s+CURRENT_TIMESTAMP", "", sql, flags=re.IGNORECASE)
    sql = re.sub(r"ON\s+UPDATE\s+CASCADE", "", sql, flags=re.IGNORECASE)
    # Remove standalone PRIMARY KEY (id) and secondary KEY lines inside CREATE TABLE
    sql = re.sub(r",\s*PRIMARY\s+KEY\s*\(\s*id\s*\)", "", sql, flags=re.IGNORECASE)
    sql = re.sub(r",\s*UNIQUE\s+KEY\s+\w+\s*\(([^)]+)\)", r", UNIQUE(\1)", sql, flags=re.IGNORECASE)
    sql = re.sub(r",\s*KEY\s+\w+\s*\([^)]+\)", "", sql, flags=re.IGNORECASE)
    return sql


@pytest.fixture
def test_db_path(tmp_path):
    """Initialize a fresh database from database/schema.sql and seed the default Admin."""
    db_file = str(tmp_path / "test_passshield.sqlite")
    schema_path = Path(__file__).resolve().parent.parent / "database" / "schema.sql"
    sqlite_ddl = _mysql_schema_to_sqlite(schema_path.read_text(encoding="utf-8"))

    conn = _SQLiteCompatConnection(db_file)
    conn._conn.executescript(sqlite_ddl)

    admin_rec = build_zero_knowledge_user_record(
        email="admin@passshield.local",
        master_password="AdminShield!2026#Secure",
        role="admin",
    )
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO users (
            email, role, status, auth_key_hash,
            kdf_algorithm, kdf_salt, kdf_params,
            wrapped_vault_key_mp, mp_wrap_iv,
            wrapped_vault_key_rk, rk_salt, rk_wrap_iv
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            admin_rec["email"],
            admin_rec["role"],
            admin_rec["status"],
            admin_rec["auth_key_hash"],
            admin_rec["kdf_algorithm"],
            admin_rec["kdf_salt"],
            admin_rec["kdf_params"],
            admin_rec["wrapped_vault_key_mp"],
            admin_rec["mp_wrap_iv"],
            admin_rec["wrapped_vault_key_rk"],
            admin_rec["rk_salt"],
            admin_rec["rk_wrap_iv"],
        ),
    )
    conn.commit()
    conn.close()
    return db_file


@pytest.fixture
def app(test_db_path):
    """Create a Flask application configured for isolated testing with CSRF enabled."""
    flask_app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-for-passshield-only",
            "WTF_CSRF_ENABLED": True,
            "SESSION_COOKIE_SECURE": False,
            "DB_CONNECTION_FACTORY": lambda: _SQLiteCompatConnection(test_db_path),
        }
    )
    return flask_app


@pytest.fixture
def client(app):
    return app.test_client()


def b64_random(n: int) -> str:
    return base64.b64encode(os.urandom(n)).decode("ascii")


def get_csrf_token(client) -> str:
    resp = client.get("/api/auth/csrf")
    assert resp.status_code == 200
    return resp.get_json()["csrf_token"]
