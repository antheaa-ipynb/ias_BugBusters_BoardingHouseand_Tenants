"""
data/seed_demo.py
Seeds normalized RBAC roles, permissions, demo accounts, and initial boarding house records.
"""

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import auth, db

ROLE_PERMISSIONS = {
    "Owner": [
        "tenants:read", "tenants:create", "tenants:update", "tenants:delete", "tenants:contact_unmasked",
        "payments:read", "payments:create", "payments:update", "payments:delete", "payments:approve",
        "maintenance:read", "maintenance:update", "maintenance:delete",
        "users:manage", "system:backup", "audit:read",
    ],
    "Caretaker": [
        "tenants:read",
        "maintenance:read", "maintenance:update",
    ],
    "Accountant": [
        "tenants:read",
        "payments:read", "payments:create", "payments:update", "payments:approve",
    ],
    "Auditor": [
        "tenants:read", "payments:read", "maintenance:read", "audit:read",
    ],
    "Tenant": [
        "tenants:read_own", "payments:read_own", "maintenance:read_own", "maintenance:create",
    ],
}


def seed() -> None:
    default_pass = os.environ.get("IAS_INIT_OWNER_PASS", "SecurePass2026!")
    pw_hash = auth.hash_password(default_pass)

    with db.get_conn() as conn:
        db.init_db(conn)

        all_perms = sorted({p for plist in ROLE_PERMISSIONS.values() for p in plist})
        for p in all_perms:
            conn.execute("INSERT OR IGNORE INTO permissions (name) VALUES (?)", (p,))
        for r_name, plist in ROLE_PERMISSIONS.items():
            conn.execute("INSERT OR IGNORE INTO roles (name) VALUES (?)", (r_name,))
            r_id = conn.execute("SELECT id FROM roles WHERE name = ?", (r_name,)).fetchone()["id"]
            for p in plist:
                p_id = conn.execute("SELECT id FROM permissions WHERE name = ?", (p,)).fetchone()["id"]
                conn.execute("INSERT OR IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)", (r_id, p_id))

        users = [
            ("owner_admin", "Owner"),
            ("care_staff", "Caretaker"),
            ("acct_staff", "Accountant"),
            ("sys_auditor", "Auditor"),
            ("tenant_Solana", "Tenant"),
            ("tenant_Riego", "Tenant"),
        ]
        user_ids = {}
        for uname, r_name in users:
            conn.execute("INSERT OR IGNORE INTO users (username, pw_hash, active) VALUES (?, ?, 1)", (uname, pw_hash))
            u_id = conn.execute("SELECT id FROM users WHERE username = ?", (uname,)).fetchone()["id"]
            r_id = conn.execute("SELECT id FROM roles WHERE name = ?", (r_name,)).fetchone()["id"]
            conn.execute("INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)", (u_id, r_id))
            user_ids[uname] = u_id

        if conn.execute("SELECT COUNT(*) FROM tenants").fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO tenants (user_id, full_name, room_number, contact_enc, balance) VALUES (?, ?, ?, ?, ?)",
                (user_ids["tenant_Solana"], "Solana Nieves Galvez", "Room 101", db.encrypt_contact("0917-555-0101"), 4500.00),
            )
            conn.execute(
                "INSERT INTO tenants (user_id, full_name, room_number, contact_enc, balance) VALUES (?, ?, ?, ?, ?)",
                (user_ids["tenant_Riego"], "Hades Riego", "Room 102", db.encrypt_contact("0918-555-0202"), 5000.00),
            )
            conn.execute(
                "INSERT INTO rent_payments (tenant_id, amount, recorded_by, status) VALUES (1, 4500.00, ?, 'Pending')",
                (user_ids["acct_staff"],),
            )
            conn.execute(
                "INSERT INTO maintenance_requests (tenant_id, issue, status) VALUES (1, 'Leaking bathroom faucet', 'Open')"
            )

        db.record_audit_event(conn, user_ids["owner_admin"], "SEED_INIT", "bug_busters_bh", "OK")
        conn.commit()
    print("Bug Busters Boarding House database seeded successfully.")


if __name__ == "__main__":
    seed()