"""Admin RBAC Blueprint (user status management, metadata stats, audit logs)."""

from flask import Blueprint, jsonify, request, session
from db import db_cursor, log_audit_event
from routes import admin_required, get_client_ip

admin_bp = Blueprint("admin", __name__, url_prefix="/api/admin")


def _iso(val):
    if val is None:
        return None
    return val.isoformat() if hasattr(val, "isoformat") else str(val)


@admin_bp.get("/overview")
@admin_required
def get_overview():
    """Return user accounts metadata and aggregate system statistics (zero vault access)."""
    with db_cursor() as cur:
        cur.execute(
            """
            SELECT
                COUNT(*) AS total_users,
                SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_users,
                SUM(CASE WHEN status = 'deactivated' THEN 1 ELSE 0 END) AS deactivated_users
            FROM users
            """
        )
        user_stats = cur.fetchone() or {}

        cur.execute("SELECT COUNT(*) AS total_vault_items FROM vault_items")
        vault_stats = cur.fetchone() or {}

        cur.execute(
            """
            SELECT id, email, role, status, failed_login_attempts, locked_until, created_at, last_login_at
            FROM users
            ORDER BY created_at DESC, id DESC
            """
        )
        users = cur.fetchall()

    formatted_users = [
        {
            "id": u["id"],
            "email": u["email"],
            "role": u["role"],
            "status": u["status"],
            "failed_login_attempts": u["failed_login_attempts"],
            "locked_until": _iso(u["locked_until"]),
            "created_at": _iso(u["created_at"]),
            "last_login_at": _iso(u["last_login_at"]),
        }
        for u in users
    ]

    return jsonify(
        {
            "stats": {
                "total_users": int(user_stats.get("total_users") or 0),
                "active_users": int(user_stats.get("active_users") or 0),
                "deactivated_users": int(user_stats.get("deactivated_users") or 0),
                "total_vault_items": int(vault_stats.get("total_vault_items") or 0),
            },
            "users": formatted_users,
        }
    ), 200


@admin_bp.patch("/users/<int:target_user_id>/status")
@admin_required
def update_user_status(target_user_id: int):
    """Activate or deactivate a student account."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    new_status = data.get("status")
    if new_status not in {"active", "deactivated"}:
        return jsonify({"error": "Status must be 'active' or 'deactivated'."}), 400

    actor_id = session["user_id"]
    if target_user_id == actor_id:
        return jsonify({"error": "You cannot modify the status of your own account."}), 400

    with db_cursor(commit=True) as cur:
        cur.execute(
            "SELECT id, email, role, status FROM users WHERE id = %s",
            (target_user_id,),
        )
        target = cur.fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404

        if target["role"] != "student":
            return jsonify({"error": "Only student accounts can be deactivated or reactivated."}), 400

        if target["status"] == new_status:
            return jsonify(
                {
                    "user": {
                        "id": target["id"],
                        "email": target["email"],
                        "role": target["role"],
                        "status": target["status"],
                    },
                    "message": f"User is already {new_status}.",
                }
            ), 200

        cur.execute(
            "UPDATE users SET status = %s WHERE id = %s",
            (new_status, target_user_id),
        )

    event_type = "USER_DEACTIVATED" if new_status == "deactivated" else "USER_REACTIVATED"
    log_audit_event(
        event_type=event_type,
        actor_user_id=actor_id,
        target_email=target["email"],
        details=f"Admin changed account status from '{target['status']}' to '{new_status}'.",
        ip_address=get_client_ip(),
    )

    return jsonify(
        {
            "user": {
                "id": target["id"],
                "email": target["email"],
                "role": target["role"],
                "status": new_status,
            },
            "message": f"Account {target['email']} is now {new_status}.",
        }
    ), 200


@admin_bp.get("/audit-logs")
@admin_required
def get_audit_logs():
    """Return recent security audit log records."""
    raw_limit = request.args.get("limit", "100")
    try:
        limit = max(1, min(500, int(raw_limit)))
    except ValueError:
        limit = 100

    event_type = request.args.get("event_type", "").strip()

    with db_cursor() as cur:
        if event_type:
            cur.execute(
                """
                SELECT a.id, a.actor_user_id, u.email AS actor_email,
                       a.event_type, a.target_email, a.details, a.ip_address, a.created_at
                FROM audit_logs a
                LEFT JOIN users u ON a.actor_user_id = u.id
                WHERE a.event_type = %s
                ORDER BY a.created_at DESC, a.id DESC
                LIMIT %s
                """,
                (event_type, limit),
            )
        else:
            cur.execute(
                """
                SELECT a.id, a.actor_user_id, u.email AS actor_email,
                       a.event_type, a.target_email, a.details, a.ip_address, a.created_at
                FROM audit_logs a
                LEFT JOIN users u ON a.actor_user_id = u.id
                ORDER BY a.created_at DESC, a.id DESC
                LIMIT %s
                """,
                (limit,),
            )
        rows = cur.fetchall()

    logs = [
        {
            "id": row["id"],
            "actor_user_id": row["actor_user_id"],
            "actor_email": row["actor_email"],
            "event_type": row["event_type"],
            "target_email": row["target_email"],
            "details": row["details"],
            "ip_address": row["ip_address"],
            "created_at": _iso(row["created_at"]),
        }
        for row in rows
    ]

    return jsonify({"logs": logs}), 200
