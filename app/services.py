
"""
services.py
"""

import functools
import sqlite3
from app import auth, db as database


class PermissionDenied(PermissionError):
    """Raised when an active user lacks the required permission or record ownership."""


def has_permission(conn: sqlite3.Connection, user_id: int, permission: str) -> bool:
    row = conn.execute(
        """SELECT 1 FROM users u
           JOIN user_roles ur ON ur.user_id = u.id
           JOIN role_permissions rp ON rp.role_id = ur.role_id
           JOIN permissions p ON p.id = rp.permission_id
           WHERE u.id = ? AND u.active = 1 AND p.name = ? LIMIT 1""",
        (user_id, permission),
    ).fetchone()
    return row is not None


def require_perm(*allowed_permissions: str):
    """Deny-by-default decorator verifying token session and DB permissions."""
    def decorator(func):
        @functools.wraps(func)
        def wrapper(token: str, *args, **kwargs):
            with database.get_conn() as conn:
                session = auth.verify_session(token, conn)
                actor_id = session["user_id"]
                if not any(has_permission(conn, actor_id, perm) for perm in allowed_permissions):
                    database.record_audit_event(conn, actor_id, "DENY", "/".join(allowed_permissions), "FAIL")
                    conn.commit()
                    raise PermissionDenied("Access denied: insufficient privileges.")
                result = func(conn, session, *args, **kwargs)
                conn.commit()
                return result
        return wrapper
    return decorator


def _verify_admin_reauth(conn: sqlite3.Connection, actor_id: int, current_password: str) -> None:
    row = conn.execute("SELECT pw_hash FROM users WHERE id = ?", (actor_id,)).fetchone()
    if row is None or not auth.verify_password(current_password or "", row["pw_hash"]):
        database.record_audit_event(conn, actor_id, "REAUTH", f"user:{actor_id}", "FAIL")
        conn.commit()
        raise PermissionDenied("Re-authentication failed: incorrect current password.")


# --- 1. Tenants Directory ---
@require_perm("tenants:read", "tenants:read_own")
def list_tenants(conn: sqlite3.Connection, session: dict) -> list[dict]:
    actor_id = session["user_id"]
    perms = session["permissions"]
    if "tenants:read" in perms:
        rows = conn.execute("SELECT * FROM tenants ORDER BY id").fetchall()
    else:
        rows = conn.execute("SELECT * FROM tenants WHERE user_id = ?", (actor_id,)).fetchall()

    results = []
    for r in rows:
        plain_contact = database.decrypt_contact(r["contact_enc"])
        if "tenants:contact_unmasked" not in perms and r["user_id"] != actor_id:
            contact_display = database.mask_contact(plain_contact)
        else:
            contact_display = plain_contact
        results.append(
            {
                "id": r["id"],
                "full_name": r["full_name"],
                "room_number": r["room_number"],
                "contact": contact_display,
                "balance": r["balance"],
            }
        )
    return results


@require_perm("tenants:create")
def create_tenant(
    conn: sqlite3.Connection, session: dict, full_name: str, room_number: str, contact: str, balance: float
) -> None:
    if not full_name.strip() or not room_number.strip() or not contact.strip():
        raise ValueError("All tenant fields are required.")
    enc = database.encrypt_contact(contact)
    conn.execute(
        "INSERT INTO tenants (full_name, room_number, contact_enc, balance) VALUES (?, ?, ?, ?)",
        (full_name.strip(), room_number.strip(), enc, float(balance)),
    )
    database.record_audit_event(conn, session["user_id"], "TENANT_CREATE", room_number.strip(), "OK")


@require_perm("tenants:update")
def update_tenant_room(conn: sqlite3.Connection, session: dict, tenant_id: int, new_room: str) -> None:
    if not new_room.strip():
        raise ValueError("New room is required.")
    cur = conn.execute("UPDATE tenants SET room_number = ? WHERE id = ?", (new_room.strip(), tenant_id))
    if cur.rowcount == 0:
        raise ValueError("Tenant ID not found.")
    database.record_audit_event(conn, session["user_id"], "TENANT_ROOM_UPDATE", f"tenant:{tenant_id}", "OK")


@require_perm("tenants:delete")
def delete_tenant(conn: sqlite3.Connection, session: dict, tenant_id: int) -> None:
    cur = conn.execute("DELETE FROM tenants WHERE id = ?", (tenant_id,))
    if cur.rowcount == 0:
        raise ValueError("Tenant ID not found.")
    database.record_audit_event(conn, session["user_id"], "TENANT_DELETE", f"tenant:{tenant_id}", "OK")


@require_perm("payments:read", "payments:read_own")
def view_single_tenant_balance(conn: sqlite3.Connection, session: dict, tenant_id: int) -> float:
    row = conn.execute("SELECT user_id, balance FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
    if row is None:
        raise ValueError("Tenant record not found.")
    if "payments:read" not in session["permissions"] and row["user_id"] != session["user_id"]:
        database.record_audit_event(conn, session["user_id"], "DENY_IDOR", f"tenant:{tenant_id}", "FAIL")
        conn.commit()
        raise PermissionDenied("Access denied: you may only view your own balance.")
    return float(row["balance"])


# --- 2. Rent Payments (Separation of Duties: recorded_by != approved_by) ---
@require_perm("payments:read", "payments:read_own")
def list_payments(conn: sqlite3.Connection, session: dict) -> list[dict]:
    actor_id = session["user_id"]
    base_sql = """
        SELECT p.id, t.full_name AS tenant, p.amount, u.username AS recorded_by, p.status
        FROM rent_payments p
        JOIN tenants t ON t.id = p.tenant_id
        JOIN users u ON u.id = p.recorded_by
    """
    if "payments:read" in session["permissions"]:
        rows = conn.execute(base_sql + " ORDER BY p.id").fetchall()
    else:
        rows = conn.execute(base_sql + " WHERE t.user_id = ? ORDER BY p.id", (actor_id,)).fetchall()
    return [dict(r) for r in rows]


@require_perm("payments:create")
def create_payment(conn: sqlite3.Connection, session: dict, tenant_id: int, amount: float) -> None:
    if amount <= 0:
        raise ValueError("Payment amount must be positive.")
    tenant = conn.execute("SELECT id FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
    if tenant is None:
        raise ValueError("Tenant ID not found.")
    conn.execute(
        "INSERT INTO rent_payments (tenant_id, amount, recorded_by, status) VALUES (?, ?, ?, 'Pending')",
        (tenant_id, float(amount), session["user_id"]),
    )
    database.record_audit_event(conn, session["user_id"], "PAYMENT_RECORD", f"tenant:{tenant_id}", "OK")


@require_perm("payments:approve")
def approve_payment(conn: sqlite3.Connection, session: dict, payment_id: int) -> None:
    actor_id = session["user_id"]
    pay = conn.execute(
        "SELECT id, tenant_id, amount, recorded_by, status FROM rent_payments WHERE id = ?", (payment_id,)
    ).fetchone()
    if pay is None:
        raise ValueError("Payment ID not found.")
    if pay["status"] == "Approved":
        raise ValueError("Payment is already approved.")
    if pay["recorded_by"] == actor_id:
        database.record_audit_event(conn, actor_id, "DENY_SOD", f"payment:{payment_id}", "FAIL")
        conn.commit()
        raise PermissionDenied("Separation of duties: you cannot approve a payment you recorded.")

    conn.execute(
        "UPDATE rent_payments SET status = 'Approved', approved_by = ? WHERE id = ?",
        (actor_id, payment_id),
    )
    conn.execute(
        "UPDATE tenants SET balance = MAX(0, balance - ?) WHERE id = ?",
        (pay["amount"], pay["tenant_id"]),
    )
    database.record_audit_event(conn, actor_id, "PAYMENT_APPROVE", f"payment:{payment_id}", "OK")


@require_perm("payments:update")
def update_payment_amount(conn: sqlite3.Connection, session: dict, payment_id: int, new_amount: float) -> None:
    if new_amount <= 0:
        raise ValueError("Amount must be positive.")
    pay = conn.execute("SELECT status FROM rent_payments WHERE id = ?", (payment_id,)).fetchone()
    if pay is None or pay["status"] == "Approved":
        raise ValueError("Only pending payments can be modified.")
    conn.execute("UPDATE rent_payments SET amount = ? WHERE id = ?", (float(new_amount), payment_id))
    database.record_audit_event(conn, session["user_id"], "PAYMENT_UPDATE", f"payment:{payment_id}", "OK")


@require_perm("payments:delete")
def delete_payment(conn: sqlite3.Connection, session: dict, payment_id: int) -> None:
    cur = conn.execute("DELETE FROM rent_payments WHERE id = ?", (payment_id,))
    if cur.rowcount == 0:
        raise ValueError("Payment ID not found.")
    database.record_audit_event(conn, session["user_id"], "PAYMENT_DELETE", f"payment:{payment_id}", "OK")


# --- 3. Maintenance Requests ---
@require_perm("maintenance:read", "maintenance:read_own")
def list_maintenance(conn: sqlite3.Connection, session: dict) -> list[dict]:
    base_sql = """
        SELECT m.id, t.full_name AS tenant, t.room_number AS room, m.issue, m.status
        FROM maintenance_requests m
        JOIN tenants t ON t.id = m.tenant_id
    """
    if "maintenance:read" in session["permissions"]:
        rows = conn.execute(base_sql + " ORDER BY m.id").fetchall()
    else:
        rows = conn.execute(base_sql + " WHERE t.user_id = ? ORDER BY m.id", (session["user_id"],)).fetchall()
    return [dict(r) for r in rows]


@require_perm("maintenance:create")
def create_maintenance(conn: sqlite3.Connection, session: dict, issue: str) -> None:
    if not issue.strip():
        raise ValueError("Please describe the maintenance issue.")
    tenant = conn.execute("SELECT id FROM tenants WHERE user_id = ?", (session["user_id"],)).fetchone()
    if tenant is None:
        raise PermissionDenied("Only linked tenant accounts may submit maintenance requests.")
    conn.execute(
        "INSERT INTO maintenance_requests (tenant_id, issue, status) VALUES (?, ?, 'Open')",
        (tenant["id"], issue.strip()),
    )
    database.record_audit_event(conn, session["user_id"], "MAINT_CREATE", f"tenant:{tenant['id']}", "OK")


@require_perm("maintenance:update")
def update_maintenance_status(conn: sqlite3.Connection, session: dict, req_id: int, status: str) -> None:
    cur = conn.execute("UPDATE maintenance_requests SET status = ? WHERE id = ?", (status, req_id))
    if cur.rowcount == 0:
        raise ValueError("Maintenance request ID not found.")
    database.record_audit_event(conn, session["user_id"], "MAINT_RESOLVE", f"maint:{req_id}", "OK")


@require_perm("maintenance:delete")
def delete_maintenance(conn: sqlite3.Connection, session: dict, req_id: int) -> None:
    cur = conn.execute("DELETE FROM maintenance_requests WHERE id = ?", (req_id,))
    if cur.rowcount == 0:
        raise ValueError("Maintenance request ID not found.")
    database.record_audit_event(conn, session["user_id"], "MAINT_DELETE", f"maint:{req_id}", "OK")


# --- 4. Admin User & Role Management (With Re-Auth & Last-Owner Protection) ---
@require_perm("users:manage")
def list_users_for_admin(conn: sqlite3.Connection, session: dict) -> list[dict]:
    rows = conn.execute(
        """SELECT u.id, u.username, u.active AS is_active, COALESCE(r.name, 'None') AS role
           FROM users u
           LEFT JOIN user_roles ur ON ur.user_id = u.id
           LEFT JOIN roles r ON r.id = ur.role_id
           ORDER BY u.id"""
    ).fetchall()
    return [dict(r) for r in rows]


@require_perm("users:manage")
def admin_create_user(
    conn: sqlite3.Connection, session: dict, username: str, password: str, role_name: str, reauth_pass: str
) -> None:
    _verify_admin_reauth(conn, session["user_id"], reauth_pass)
    if not username.strip() or not role_name:
        raise ValueError("Username and role are required.")
    pw_hash = auth.hash_password(password)
    role = conn.execute("SELECT id FROM roles WHERE name = ?", (role_name,)).fetchone()
    if role is None:
        raise ValueError("Invalid role selected.")
    cur = conn.execute("INSERT INTO users (username, pw_hash, active) VALUES (?, ?, 1)", (username.strip(), pw_hash))
    conn.execute("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", (cur.lastrowid, role["id"]))
    database.record_audit_event(conn, session["user_id"], "USER_CREATE", username.strip(), "OK")


@require_perm("users:manage")
def admin_change_user_role(
    conn: sqlite3.Connection, session: dict, target_user_id: int, role_name: str, reauth_pass: str
) -> None:
    _verify_admin_reauth(conn, session["user_id"], reauth_pass)
    role = conn.execute("SELECT id FROM roles WHERE name = ?", (role_name,)).fetchone()
    if role is None:
        raise ValueError("Invalid role selected.")
    conn.execute("DELETE FROM user_roles WHERE user_id = ?", (target_user_id,))
    conn.execute("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", (target_user_id, role["id"]))
    database.record_audit_event(conn, session["user_id"], "ROLE_CHANGE", f"user:{target_user_id}->{role_name}", "OK")


@require_perm("users:manage")
def admin_reset_password(
    conn: sqlite3.Connection, session: dict, target_user_id: int, new_password: str, reauth_pass: str
) -> None:
    _verify_admin_reauth(conn, session["user_id"], reauth_pass)
    pw_hash = auth.hash_password(new_password)
    cur = conn.execute(
        "UPDATE users SET pw_hash = ?, failed = 0, locked_until = NULL WHERE id = ?",
        (pw_hash, target_user_id),
    )
    if cur.rowcount == 0:
        raise ValueError("Target User ID not found.")
    database.record_audit_event(conn, session["user_id"], "PASSWORD_RESET", f"user:{target_user_id}", "OK")


@require_perm("users:manage")
def admin_set_user_active(
    conn: sqlite3.Connection, session: dict, target_user_id: int, is_active: bool, reauth_pass: str
) -> None:
    _verify_admin_reauth(conn, session["user_id"], reauth_pass)
    if target_user_id == session["user_id"] and not is_active:
        raise ValueError("You cannot deactivate your own active Owner account.")
    conn.execute("UPDATE users SET active = ? WHERE id = ?", (1 if is_active else 0, target_user_id))
    database.record_audit_event(
        conn, session["user_id"], "USER_STATUS", f"user:{target_user_id}->{int(is_active)}", "OK"
    )


# --- 5. Backups & 6. Audit Logs ---
@require_perm("system:backup")
def trigger_backup(conn: sqlite3.Connection, session: dict) -> str:
    path = database.create_backup()
    database.record_audit_event(conn, session["user_id"], "DB_BACKUP", "sqlite", "OK")
    return path


@require_perm("system:backup")
def trigger_restore(conn: sqlite3.Connection, session: dict, backup_path: str) -> None:
    database.restore_backup(backup_path)
    with database.get_conn() as restored_conn:
        database.record_audit_event(restored_conn, session["user_id"], "DB_RESTORE", "sqlite", "OK")
        restored_conn.commit()


@require_perm("audit:read")
def list_audit_logs(conn: sqlite3.Connection, session: dict, limit: int = 10) -> list[tuple]:
    rows = conn.execute(
        """SELECT a.id, a.stamp, COALESCE(u.username, 'system'), a.action, a.outcome, a.entry_hash
           FROM audit_log a
           LEFT JOIN users u ON u.id = a.actor_id
           ORDER BY a.id DESC LIMIT ?""",
        (limit,),
    ).fetchall()
    return [tuple(r) for r in rows]


@require_perm("audit:read")
def run_audit_verification(conn: sqlite3.Connection, session: dict) -> tuple[bool, str]:
    return database.verify_audit_chain(conn)