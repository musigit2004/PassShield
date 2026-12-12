"""Encrypted Vault CRUD Blueprint (strictly ciphertext-only, owner-isolated)."""

import base64
import binascii
from flask import Blueprint, jsonify, request, session
from db import db_cursor, log_audit_event
from routes import get_client_ip, login_required

vault_bp = Blueprint("vault", __name__, url_prefix="/api/vault")

_FORBIDDEN_PLAINTEXT_KEYS = {
    "title",
    "username",
    "password",
    "url",
    "notes",
    "category",
    "plaintext",
    "vault_key",
}


def _decode_b64(value: object, exact_len: int | None = None, min_len: int = 1, max_len: int = 262144) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    if exact_len is not None and len(raw) != exact_len:
        return None
    if len(raw) < min_len or len(raw) > max_len:
        return None
    return raw


def _validate_encrypted_item_payload(data: object) -> tuple[dict | None, str | None]:
    if not isinstance(data, dict):
        return None, "Invalid JSON payload."

    if any(k in _FORBIDDEN_PLAINTEXT_KEYS for k in data.keys()):
        return None, "Plaintext credential fields are not allowed on the server."

    if _decode_b64(data.get("ciphertext"), min_len=16, max_len=262144) is None:
        return None, "Invalid encrypted ciphertext payload."
    if _decode_b64(data.get("salt"), exact_len=16) is None:
        return None, "Invalid per-item salt (expected 16 bytes)."
    if _decode_b64(data.get("iv"), exact_len=12) is None:
        return None, "Invalid per-item IV (expected 12 bytes)."

    format_version = data.get("format_version", 1)
    if not isinstance(format_version, int) or format_version != 1:
        return None, "Unsupported encryption format_version."

    return {
        "ciphertext": data["ciphertext"],
        "salt": data["salt"],
        "iv": data["iv"],
        "format_version": format_version,
    }, None


def _serialize_item(row: dict) -> dict:
    created = row["created_at"]
    updated = row["updated_at"]
    return {
        "id": row["id"],
        "ciphertext": row["ciphertext"],
        "salt": row["salt"],
        "iv": row["iv"],
        "format_version": row["format_version"],
        "created_at": created.isoformat() if hasattr(created, "isoformat") else str(created),
        "updated_at": updated.isoformat() if hasattr(updated, "isoformat") else str(updated),
    }


@vault_bp.get("/items")
@login_required
def list_items():
    """Return all encrypted vault items belonging to the authenticated user."""
    user_id = session["user_id"]
    with db_cursor() as cur:
        cur.execute(
            """
            SELECT id, ciphertext, salt, iv, format_version, created_at, updated_at
            FROM vault_items
            WHERE user_id = %s
            ORDER BY updated_at DESC, id DESC
            """,
            (user_id,),
        )
        rows = cur.fetchall()

    return jsonify({"items": [_serialize_item(row) for row in rows]}), 200


@vault_bp.post("/items")
@login_required
def create_item():
    """Store a new client-encrypted vault item for the authenticated user."""
    payload, error = _validate_encrypted_item_payload(request.get_json(silent=True))
    if error:
        return jsonify({"error": error}), 400

    user_id = session["user_id"]
    with db_cursor(commit=True) as cur:
        cur.execute(
            """
            INSERT INTO vault_items (user_id, ciphertext, salt, iv, format_version)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                user_id,
                payload["ciphertext"],
                payload["salt"],
                payload["iv"],
                payload["format_version"],
            ),
        )
        new_id = cur.lastrowid
        cur.execute(
            """
            SELECT id, ciphertext, salt, iv, format_version, created_at, updated_at
            FROM vault_items
            WHERE id = %s AND user_id = %s
            """,
            (new_id, user_id),
        )
        row = cur.fetchone()

    log_audit_event(
        event_type="VAULT_ITEM_CREATED",
        actor_user_id=user_id,
        target_email=session.get("email"),
        details=f"Created encrypted vault item #{new_id}.",
        ip_address=get_client_ip(),
    )

    return jsonify({"item": _serialize_item(row)}), 201


@vault_bp.get("/items/<int:item_id>")
@login_required
def get_item(item_id: int):
    """Return a single encrypted vault item if owned by the authenticated user."""
    user_id = session["user_id"]
    with db_cursor() as cur:
        cur.execute(
            """
            SELECT id, ciphertext, salt, iv, format_version, created_at, updated_at
            FROM vault_items
            WHERE id = %s AND user_id = %s
            """,
            (item_id, user_id),
        )
        row = cur.fetchone()

    if not row:
        return jsonify({"error": "Vault item not found."}), 404

    return jsonify({"item": _serialize_item(row)}), 200


@vault_bp.put("/items/<int:item_id>")
@login_required
def update_item(item_id: int):
    """Replace an encrypted vault item using a fresh IV and salt."""
    payload, error = _validate_encrypted_item_payload(request.get_json(silent=True))
    if error:
        return jsonify({"error": error}), 400

    user_id = session["user_id"]
    with db_cursor(commit=True) as cur:
        cur.execute(
            "SELECT id, salt, iv FROM vault_items WHERE id = %s AND user_id = %s",
            (item_id, user_id),
        )
        existing = cur.fetchone()
        if not existing:
            return jsonify({"error": "Vault item not found."}), 404

        if payload["iv"] == existing["iv"] or payload["salt"] == existing["salt"]:
            return jsonify({"error": "A fresh IV and salt are required on every edit."}), 400

        cur.execute(
            """
            UPDATE vault_items
            SET ciphertext = %s,
                salt = %s,
                iv = %s,
                format_version = %s
            WHERE id = %s AND user_id = %s
            """,
            (
                payload["ciphertext"],
                payload["salt"],
                payload["iv"],
                payload["format_version"],
                item_id,
                user_id,
            ),
        )
        cur.execute(
            """
            SELECT id, ciphertext, salt, iv, format_version, created_at, updated_at
            FROM vault_items
            WHERE id = %s AND user_id = %s
            """,
            (item_id, user_id),
        )
        row = cur.fetchone()

    log_audit_event(
        event_type="VAULT_ITEM_UPDATED",
        actor_user_id=user_id,
        target_email=session.get("email"),
        details=f"Updated encrypted vault item #{item_id}.",
        ip_address=get_client_ip(),
    )

    return jsonify({"item": _serialize_item(row)}), 200


@vault_bp.delete("/items/<int:item_id>")
@login_required
def delete_item(item_id: int):
    """Delete an encrypted vault item owned by the authenticated user."""
    user_id = session["user_id"]
    with db_cursor(commit=True) as cur:
        cur.execute(
            "DELETE FROM vault_items WHERE id = %s AND user_id = %s",
            (item_id, user_id),
        )
        if cur.rowcount == 0:
            return jsonify({"error": "Vault item not found."}), 404

    log_audit_event(
        event_type="VAULT_ITEM_DELETED",
        actor_user_id=user_id,
        target_email=session.get("email"),
        details=f"Deleted encrypted vault item #{item_id}.",
        ip_address=get_client_ip(),
    )

    return jsonify({"message": "Credential deleted."}), 200
