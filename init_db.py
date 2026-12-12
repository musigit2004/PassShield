"""Initialize MySQL schema and seed the default Zero-Knowledge Admin account."""

import base64
import json
import os
from pathlib import Path
from argon2 import PasswordHasher
from argon2.low_level import Type, hash_secret_raw
import certifi
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import pymysql
import pymysql.cursors
from config import Config


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def build_zero_knowledge_user_record(email: str, master_password: str, role: str = "admin") -> dict:
    """Derive a Zero-Knowledge user record matching static/js/crypto.js byte-for-byte."""
    kdf_salt = os.urandom(16)
    kdf_params = {
        "memoryCost": 65536,
        "timeCost": 3,
        "parallelism": 1,
        "hashLength": 32,
    }
    key_material = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=kdf_salt,
        time_cost=kdf_params["timeCost"],
        memory_cost=kdf_params["memoryCost"],
        parallelism=kdf_params["parallelism"],
        hash_len=kdf_params["hashLength"],
        type=Type.ID,
        version=0x13,
    )

    auth_key_bytes = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=kdf_salt,
        info=b"PassShield-AuthKey-v1",
    ).derive(key_material)

    mek_bytes = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=kdf_salt,
        info=b"PassShield-MasterEncKey-v1",
    ).derive(key_material)

    vault_key_bytes = os.urandom(32)
    mp_wrap_iv = os.urandom(12)
    wrapped_vault_key_mp = AESGCM(mek_bytes).encrypt(
        mp_wrap_iv, vault_key_bytes, b"PassShield-VaultKeyWrap-MP-v1"
    )

    recovery_key_bytes = os.urandom(32)
    rk_salt = os.urandom(16)
    rk_wrap_iv = os.urandom(12)
    rk_wrap_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=rk_salt,
        info=b"PassShield-RecoveryWrapKey-v1",
    ).derive(recovery_key_bytes)
    wrapped_vault_key_rk = AESGCM(rk_wrap_key).encrypt(
        rk_wrap_iv, vault_key_bytes, b"PassShield-VaultKeyWrap-RK-v1"
    )

    auth_key_b64 = _b64(auth_key_bytes)
    auth_key_hash = PasswordHasher().hash(auth_key_b64)

    return {
        "email": email.strip().lower(),
        "role": role,
        "status": "active",
        "auth_key_hash": auth_key_hash,
        "kdf_algorithm": "argon2id",
        "kdf_salt": _b64(kdf_salt),
        "kdf_params": json.dumps(kdf_params),
        "wrapped_vault_key_mp": _b64(wrapped_vault_key_mp),
        "mp_wrap_iv": _b64(mp_wrap_iv),
        "wrapped_vault_key_rk": _b64(wrapped_vault_key_rk),
        "rk_salt": _b64(rk_salt),
        "rk_wrap_iv": _b64(rk_wrap_iv),
    }


def _split_sql_statements(sql_text: str) -> list[str]:
    statements = []
    current = []
    for line in sql_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        current.append(line)
        if stripped.endswith(";"):
            stmt = "\n".join(current).strip().rstrip(";").strip()
            if stmt:
                statements.append(stmt)
            current = []
    trailing = "\n".join(current).strip().rstrip(";").strip()
    if trailing:
        statements.append(trailing)
    return statements


def init_database() -> None:
    """Create database if needed, apply database/schema.sql, and seed default Admin."""
    schema_path = Path(__file__).resolve().parent / "database" / "schema.sql"
    schema_sql = schema_path.read_text(encoding="utf-8")

    connect_kwargs = {
        "host": Config.MYSQL_HOST,
        "port": Config.MYSQL_PORT,
        "user": Config.MYSQL_USER,
        "password": Config.MYSQL_PASSWORD,
        "charset": "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor,
        "autocommit": False,
    }
    if Config.MYSQL_SSL:
        connect_kwargs["ssl"] = {"ca": certifi.where()}

    conn = pymysql.connect(**connect_kwargs)

    try:
        with conn.cursor() as cur:
            db_name = Config.MYSQL_DATABASE.replace("`", "")
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{db_name}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
            cur.execute(f"USE `{db_name}`")

            for stmt in _split_sql_statements(schema_sql):
                cur.execute(stmt)

            admin_email = Config.DEFAULT_ADMIN_EMAIL.strip().lower()
            cur.execute("SELECT id FROM users WHERE email = %s", (admin_email,))
            existing_admin = cur.fetchone()

            if not existing_admin:
                admin_record = build_zero_knowledge_user_record(
                    email=admin_email,
                    master_password=Config.DEFAULT_ADMIN_PASSWORD,
                    role="admin",
                )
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
                        admin_record["email"],
                        admin_record["role"],
                        admin_record["status"],
                        admin_record["auth_key_hash"],
                        admin_record["kdf_algorithm"],
                        admin_record["kdf_salt"],
                        admin_record["kdf_params"],
                        admin_record["wrapped_vault_key_mp"],
                        admin_record["mp_wrap_iv"],
                        admin_record["wrapped_vault_key_rk"],
                        admin_record["rk_salt"],
                        admin_record["rk_wrap_iv"],
                    ),
                )
                admin_id = cur.lastrowid
                cur.execute(
                    """
                    INSERT INTO audit_logs (actor_user_id, event_type, target_email, details, ip_address)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        admin_id,
                        "ADMIN_SEEDED",
                        admin_email,
                        "Default zero-knowledge admin account initialized via init_db.py.",
                        "127.0.0.1",
                    ),
                )
                print(f"[PassShield] Created default Admin account: {admin_email}")
            else:
                print(f"[PassShield] Default Admin account already exists: {admin_email}")

        conn.commit()
        print("[PassShield] Database initialization completed successfully.")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    init_database()
