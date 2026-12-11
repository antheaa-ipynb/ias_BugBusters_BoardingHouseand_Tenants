# Scenario 9: Boarding House and Tenants
# Final Project in IAS
#
# Members:
# Catangui, Lai Pauline
# Hernandez, Antoinitte
# Pacer, Thea Ann

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import flet as ft
from app import auth, db
from app import services as svc

# --- UI Theme & Visual Separation (CO1: CIA Triad) ---
BG_DARK = "#0B0B0E"
SURFACE_DARK = "#16161D"
CARD_DARK = "#1E1E28"
PINK_PRIMARY = "#FF69B4"
PINK_ACCENT = "#F72585"
PINK_LIGHT = "#FFB3D9"
TEXT_LIGHT = "#F8F8FA"


def setup_page(page: ft.Page) -> None:
    page.title = "Bug Busters Boarding House // Tenant & Access Portal"
    page.bgcolor = BG_DARK
    page.theme_mode = ft.ThemeMode.DARK
    page.padding = 24
    page.scroll = ft.ScrollMode.AUTO


# --- Controlled Error Handling (CO3: Prevent Stack Trace / Info Leakage) ---
def format_error(ex: Exception) -> str:
    if isinstance(ex, (PermissionError, ValueError)):
        return str(ex)
    return "Operation failed or access denied."


def show_banner(page: ft.Page, msg: str, error: bool = False) -> None:
    page.snack_bar = ft.SnackBar(
        content=ft.Text(msg, color=TEXT_LIGHT, weight=ft.FontWeight.BOLD),
        bgcolor="#B00020" if error else PINK_ACCENT,
    )
    page.open(page.snack_bar)
    page.update()
   


# --- Authentication Screen (CO6 | Gate G1: Password Policy & Gate G2: Login Handling) ---
def build_login_screen(page: ft.Page, state: dict, on_authenticated) -> None:
    page.controls.clear()

    user_input = ft.TextField(
        label="Username",
        width=340,
        border_color=PINK_PRIMARY,
        focused_border_color=PINK_ACCENT,
    )
    pass_input = ft.TextField(
        label="Password",
        password=True,
        can_reveal_password=True,
        width=340,
        border_color=PINK_PRIMARY,
        focused_border_color=PINK_ACCENT,
    )
    error_label = ft.Text(
        "",
        color="#FF5252",
        size=13,
        weight=ft.FontWeight.BOLD,
        visible=False,
    )

    def handle_login(e) -> None:
        try:
            # Validates credentials, checks lockout throttling, and issues signed JWT (G2)
            error_label.visible = False
            state["token"] = auth.login_user(user_input.value, pass_input.value)
            on_authenticated()
        except Exception as ex:
            msg = format_error(ex)
            error_label.value = msg
            error_label.visible = True
            show_banner(page, msg, error=True)

    # Demo role overview (Gate G4: Roles & permissions stored in database)
    accounts_card = ft.Container(
        bgcolor=SURFACE_DARK,
        border=ft.border.all(1, PINK_PRIMARY),
        border_radius=12,
        padding=16,
        width=540,
        content=ft.Column(
            [
                ft.Text(
                    "Demo Accounts (Use password configured in .env)",
                    color=PINK_PRIMARY,
                    weight=ft.FontWeight.BOLD,
                ),
                ft.Text("• owner_admin (Owner) — Full access, user management & backups", color=TEXT_LIGHT, size=13),
                ft.Text("• care_staff (Caretaker) — Masked contacts & maintenance requests", color=TEXT_LIGHT, size=13),
                ft.Text("• acct_staff (Accountant) — Rent payments & approvals", color=TEXT_LIGHT, size=13),
                ft.Text("• sys_auditor (Auditor) — Read-only view & audit log verification", color=TEXT_LIGHT, size=13),
                ft.Text("• tenant_Solana / tenant_Riego (Tenant) — Own balance & maintenance", color=TEXT_LIGHT, size=13),
            ],
            spacing=5,
        ),
    )

    page.add(
        ft.Column(
            [
                ft.Text("Bug Busters Boarding House", size=30, weight=ft.FontWeight.BOLD, color=PINK_PRIMARY),
                ft.Text("Tenant & Rent Management Portal", size=14, color=PINK_LIGHT),
                ft.Container(height=10),
                user_input,
                pass_input,
                ft.ElevatedButton(
                    "Sign In",
                    on_click=handle_login,
                    width=340,
                    bgcolor=PINK_ACCENT,
                    color=TEXT_LIGHT,
                ),
                error_label,
                ft.Container(height=12),
                accounts_card,
            ],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=12,
        )
    )
    page.update()


# --- Main Workspace (CO6 and Gate G3: Session Verification & Gate G4/G5: DB RBAC) ---
def build_dashboard(page: ft.Page, state: dict, on_logout_redirect) -> None:
    try:
        # Verifies PyJWT signature, expiry, and live database active status/permissions (G3)
        session = auth.verify_session(state["token"] or "")
    except Exception as ex:
        state["token"] = None
        show_banner(page, format_error(ex), error=True)
        on_logout_redirect()
        return

    perms = session["permissions"]
    page.controls.clear()
    roles_str = ", ".join(session["roles"])

    def handle_logout(e) -> None:
        # Clears active JWT from client session state (G3)
        state["token"] = None
        on_logout_redirect()

    def run_action(fn, success_msg: str) -> None:
        try:
            fn()
            show_banner(page, success_msg)
            build_dashboard(page, state, on_logout_redirect)
        except Exception as ex:
            show_banner(page, format_error(ex), error=True)

    # Top header bar
    page.add(
        ft.Container(
            bgcolor=SURFACE_DARK,
            padding=16,
            border_radius=10,
            border=ft.border.all(1, PINK_ACCENT),
            content=ft.Row(
                [
                    ft.Column(
                        [
                            ft.Text(
                                "Bug Busters Boarding House Portal",
                                size=20,
                                weight=ft.FontWeight.BOLD,
                                color=PINK_PRIMARY,
                            ),
                            ft.Text(
                                f"Signed in as {session['username']} ({roles_str})",
                                color=PINK_LIGHT,
                            ),
                        ]
                    ),
                    ft.OutlinedButton("Log Out", on_click=handle_logout, style=ft.ButtonStyle(color=PINK_PRIMARY)),
                ],
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            ),
        )
    )

    # --- 1. Tenants Directory (CO1: Fernet Encryption | CO3 & Gate G5: Ownership & Masking) ---
    if "tenants:read" in perms or "tenants:read_own" in perms:
        tenants = svc.list_tenants(state["token"])
        t_rows = []
        for t in tenants:
            actions = []
            if "tenants:delete" in perms:
                actions.append(
                    ft.TextButton(
                        "Remove",
                        on_click=lambda e, tid=t["id"]: run_action(
                            lambda: svc.delete_tenant(state["token"], tid), f"Removed Tenant ID {tid}"
                        ),
                    )
                )
            t_rows.append(
                ft.DataRow(
                    cells=[
                        ft.DataCell(ft.Text(str(t["id"]))),
                        ft.DataCell(ft.Text(t["full_name"])),
                        ft.DataCell(ft.Text(t["room_number"])),
                        ft.DataCell(ft.Text(t["contact"])),
                        ft.DataCell(
                            ft.Text(f"₱{t['balance']:,.2f}" if isinstance(t["balance"], (int, float)) else t["balance"])
                        ),
                        ft.DataCell(ft.Row(actions) if actions else ft.Text("-")),
                    ]
                )
            )

        page.add(
            ft.Text("Tenants Directory", size=17, weight=ft.FontWeight.BOLD, color=PINK_PRIMARY),
            ft.DataTable(
                bgcolor=CARD_DARK,
                border=ft.border.all(1, PINK_PRIMARY),
                columns=[
                    ft.DataColumn(ft.Text("ID", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Full Name", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Room", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Contact Number", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Balance", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Action", color=PINK_LIGHT)),
                ],
                rows=t_rows,
            ),
        )

    if "tenants:create" in perms:
        fn_in = ft.TextField(label="Tenant Name", width=170, border_color=PINK_PRIMARY)
        rm_in = ft.TextField(label="Room", width=120, border_color=PINK_PRIMARY)
        ct_in = ft.TextField(label="Contact", width=140, border_color=PINK_PRIMARY)
        bl_in = ft.TextField(label="Initial Balance", width=120, border_color=PINK_PRIMARY)
        page.add(
            ft.Row(
                [
                    fn_in,
                    rm_in,
                    ct_in,
                    bl_in,
                    ft.ElevatedButton(
                        "Add Tenant",
                        bgcolor=PINK_ACCENT,
                        color=TEXT_LIGHT,
                        on_click=lambda e: run_action(
                            lambda: svc.create_tenant(
                                state["token"], fn_in.value, rm_in.value, ct_in.value, float(bl_in.value)
                            ),
                            "Tenant added!",
                        ),
                    ),
                ]
            )
        )

    if "tenants:update" in perms:
        ut_id = ft.TextField(label="Tenant ID", width=110, border_color=PINK_PRIMARY)
        ut_rm = ft.TextField(label="New Room", width=150, border_color=PINK_PRIMARY)
        page.add(
            ft.Row(
                [
                    ut_id,
                    ut_rm,
                    ft.ElevatedButton(
                        "Update Room",
                        bgcolor=PINK_ACCENT,
                        color=TEXT_LIGHT,
                        on_click=lambda e: run_action(
                            lambda: svc.update_tenant_room(state["token"], int(ut_id.value), ut_rm.value),
                            "Room updated!",
                        ),
                    ),
                ]
            )
        )

    # Ownership check / Anti-IDOR lookup for tenants (CO3 | Gate G5)
    if "payments:read_own" in perms and "payments:read" not in perms:
        idor_id = ft.TextField(label="Check Balance by Tenant ID", width=210, border_color=PINK_PRIMARY)

        def check_balance(e) -> None:
            try:
                bal = svc.view_single_tenant_balance(state["token"], int(idor_id.value))
                show_banner(page, f"Your current balance is ₱{bal:,.2f}")
            except Exception as ex:
                show_banner(page, format_error(ex), error=True)

        page.add(
            ft.Row(
                [
                    idor_id,
                    ft.ElevatedButton(
                        "Check Balance",
                        bgcolor=PINK_ACCENT,
                        color=TEXT_LIGHT,
                        on_click=check_balance,
                    ),
                ]
            )
        )

    # --- 2. Rent Payments (CO2 & Gate G5: Separation of Duties - recorded_by != approved_by) ---
    if "payments:read" in perms or "payments:read_own" in perms:
        payments = svc.list_payments(state["token"])
        p_rows = []
        for p in payments:
            p_actions = []
            if "payments:approve" in perms and p["status"] != "Approved":
                p_actions.append(
                    ft.TextButton(
                        "Approve Payment",
                        on_click=lambda e, pid=p["id"]: run_action(
                            lambda: svc.approve_payment(state["token"], pid), "Payment approved!"
                        ),
                    )
                )
            if "payments:delete" in perms:
                p_actions.append(
                    ft.TextButton(
                        "Delete",
                        on_click=lambda e, pid=p["id"]: run_action(
                            lambda: svc.delete_payment(state["token"], pid), f"Deleted Payment ID {pid}"
                        ),
                    )
                )
            p_rows.append(
                ft.DataRow(
                    cells=[
                        ft.DataCell(ft.Text(str(p["id"]))),
                        ft.DataCell(ft.Text(p["tenant"])),
                        ft.DataCell(ft.Text(f"₱{p['amount']:,.2f}")),
                        ft.DataCell(ft.Text(p["recorded_by"])),
                        ft.DataCell(ft.Text(p["status"])),
                        ft.DataCell(ft.Row(p_actions) if p_actions else ft.Text("-")),
                    ]
                )
            )

        page.add(
            ft.Divider(color=PINK_PRIMARY),
            ft.Text("Rent Payments", size=17, weight=ft.FontWeight.BOLD, color=PINK_PRIMARY),
            ft.DataTable(
                bgcolor=CARD_DARK,
                border=ft.border.all(1, PINK_PRIMARY),
                columns=[
                    ft.DataColumn(ft.Text("Pay ID", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Tenant", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Amount", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Recorded By", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Status", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Action", color=PINK_LIGHT)),
                ],
                rows=p_rows,
            ),
        )

    if "payments:create" in perms:
        pt_id = ft.TextField(label="Tenant ID", width=110, border_color=PINK_PRIMARY)
        pt_amt = ft.TextField(label="Amount (₱)", width=140, border_color=PINK_PRIMARY)
        page.add(
            ft.Row(
                [
                    pt_id,
                    pt_amt,
                    ft.ElevatedButton(
                        "Record Payment",
                        bgcolor=PINK_ACCENT,
                        color=TEXT_LIGHT,
                        on_click=lambda e: run_action(
                            lambda: svc.create_payment(state["token"], int(pt_id.value), float(pt_amt.value)),
                            "Payment recorded (awaiting approval)!",
                        ),
                    ),
                ]
            )
        )

    if "payments:update" in perms:
        up_id = ft.TextField(label="Pay ID", width=110, border_color=PINK_PRIMARY)
        up_amt = ft.TextField(label="New Amount (₱)", width=140, border_color=PINK_PRIMARY)
        page.add(
            ft.Row(
                [
                    up_id,
                    up_amt,
                    ft.ElevatedButton(
                        "Update Payment",
                        bgcolor=PINK_ACCENT,
                        color=TEXT_LIGHT,
                        on_click=lambda e: run_action(
                            lambda: svc.update_payment_amount(state["token"], int(up_id.value), float(up_amt.value)),
                            "Payment amount updated!",
                        ),
                    ),
                ]
            )
        )

    # --- 3. Maintenance Requests (CO6 & Gate G5: Least-Privilege Scoped Access) ---
    if "maintenance:read" in perms or "maintenance:read_own" in perms:
        maint = svc.list_maintenance(state["token"])
        m_rows = []
        for m in maint:
            m_actions = []
            if "maintenance:update" in perms and m["status"] != "Resolved":
                m_actions.append(
                    ft.TextButton(
                        "Mark Resolved",
                        on_click=lambda e, mid=m["id"]: run_action(
                            lambda: svc.update_maintenance_status(state["token"], mid, "Resolved"), "Marked as resolved!"
                        ),
                    )
                )
            if "maintenance:delete" in perms:
                m_actions.append(
                    ft.TextButton(
                        "Delete",
                        on_click=lambda e, mid=m["id"]: run_action(
                            lambda: svc.delete_maintenance(state["token"], mid), f"Deleted Request ID {mid}"
                        ),
                    )
                )
            m_rows.append(
                ft.DataRow(
                    cells=[
                        ft.DataCell(ft.Text(str(m["id"]))),
                        ft.DataCell(ft.Text(f"{m['tenant']} ({m['room']})")),
                        ft.DataCell(ft.Text(m["issue"])),
                        ft.DataCell(ft.Text(m["status"])),
                        ft.DataCell(ft.Row(m_actions) if m_actions else ft.Text("-")),
                    ]
                )
            )

        page.add(
            ft.Divider(color=PINK_PRIMARY),
            ft.Text("Maintenance Requests", size=17, weight=ft.FontWeight.BOLD, color=PINK_PRIMARY),
            ft.DataTable(
                bgcolor=CARD_DARK,
                border=ft.border.all(1, PINK_PRIMARY),
                columns=[
                    ft.DataColumn(ft.Text("ID", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Tenant", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Issue", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Status", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Action", color=PINK_LIGHT)),
                ],
                rows=m_rows,
            ),
        )

    if "maintenance:create" in perms:
        iss_in = ft.TextField(label="Describe Maintenance Issue", width=320, border_color=PINK_PRIMARY)
        page.add(
            ft.Row(
                [
                    iss_in,
                    ft.ElevatedButton(
                        "Submit Request",
                        bgcolor=PINK_ACCENT,
                        color=TEXT_LIGHT,
                        on_click=lambda e: run_action(
                            lambda: svc.create_maintenance(state["token"], iss_in.value), "Maintenance request submitted!"
                        ),
                    ),
                ]
            )
        )

    # --- 4. User Accounts & Roles (CO5 & CO6 | Gate G1 & G6: Admin Safeguards & Re-Auth) ---
    if "users:manage" in perms:
        page.add(
            ft.Divider(color=PINK_PRIMARY),
            ft.Text("User Accounts & Roles", size=17, weight=ft.FontWeight.BOLD, color=PINK_PRIMARY),
        )
        nu_name = ft.TextField(label="New Username", width=150, border_color=PINK_PRIMARY)
        nu_pass = ft.TextField(label="Password (12+ chars)", password=True, width=180, border_color=PINK_PRIMARY)
        nu_role = ft.Dropdown(
            label="Role",
            width=140,
            border_color=PINK_PRIMARY,
            options=[ft.dropdown.Option(r) for r in ("Owner", "Caretaker", "Accountant", "Tenant", "Auditor")],
        )
        reauth_pass = ft.TextField(label="Your Current Password", password=True, width=190, border_color=PINK_PRIMARY)

        page.add(
            ft.Row(
                [
                    nu_name,
                    nu_pass,
                    nu_role,
                    reauth_pass,
                    ft.ElevatedButton(
                        "Create Account",
                        bgcolor=PINK_ACCENT,
                        color=TEXT_LIGHT,
                        on_click=lambda e: run_action(
                            lambda: svc.admin_create_user(
                                state["token"], nu_name.value, nu_pass.value, nu_role.value, reauth_pass.value
                            ),
                            "Account created!",
                        ),
                    ),
                ]
            )
        )

        target_uid = ft.TextField(label="Target User ID", width=130, border_color=PINK_PRIMARY)
        assign_role = ft.Dropdown(
            label="Assign Role",
            width=140,
            border_color=PINK_PRIMARY,
            options=[ft.dropdown.Option(r) for r in ("Owner", "Caretaker", "Accountant", "Tenant", "Auditor")],
        )
        reset_pwd = ft.TextField(label="New Password (12+)", password=True, width=180, border_color=PINK_PRIMARY)

        page.add(
            ft.Row(
                [
                    target_uid,
                    assign_role,
                    ft.ElevatedButton(
                        "Change Role",
                        bgcolor=PINK_ACCENT,
                        color=TEXT_LIGHT,
                        on_click=lambda e: run_action(
                            lambda: svc.admin_change_user_role(
                                state["token"], int(target_uid.value), assign_role.value, reauth_pass.value
                            ),
                            "Role updated!",
                        ),
                    ),
                    reset_pwd,
                    ft.OutlinedButton(
                        "Reset Password",
                        style=ft.ButtonStyle(color=PINK_PRIMARY),
                        on_click=lambda e: run_action(
                            lambda: svc.admin_reset_password(
                                state["token"], int(target_uid.value), reset_pwd.value, reauth_pass.value
                            ),
                            "Password reset!",
                        ),
                    ),
                ]
            )
        )

        all_users = svc.list_users_for_admin(state["token"])
        u_rows = []
        for u in all_users:
            toggle_label = "Deactivate" if u["is_active"] == 1 else "Reactivate"
            target_state = u["is_active"] != 1
            u_rows.append(
                ft.DataRow(
                    cells=[
                        ft.DataCell(ft.Text(str(u["id"]))),
                        ft.DataCell(ft.Text(u["username"])),
                        ft.DataCell(ft.Text(u["role"])),
                        ft.DataCell(ft.Text("Active" if u["is_active"] == 1 else "Inactive")),
                        ft.DataCell(
                            ft.TextButton(
                                toggle_label,
                                on_click=lambda e, tid=u["id"], st=target_state: run_action(
                                    lambda: svc.admin_set_user_active(
                                        state["token"], tid, st, reauth_pass.value
                                    ),
                                    f"Updated User ID {tid} status!",
                                ),
                            )
                        ),
                    ]
                )
            )

        page.add(
            ft.DataTable(
                bgcolor=CARD_DARK,
                border=ft.border.all(1, PINK_PRIMARY),
                columns=[
                    ft.DataColumn(ft.Text("User ID", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Username", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Role", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Status", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Account Access", color=PINK_LIGHT)),
                ],
                rows=u_rows,
            )
        )

    # --- 5. Database Backups & Recovery (CO4: BIA, BCP & DRP | Gate G5) ---
    if "system:backup" in perms:
        def do_backup(e) -> None:
            try:
                path = svc.trigger_backup(state["token"])
                show_banner(page, f"Backup saved: {os.path.basename(path)}")
                build_dashboard(page, state, on_logout_redirect)
            except Exception as ex:
                show_banner(page, format_error(ex), error=True)

        def do_restore(e) -> None:
            try:
                files = sorted(os.listdir(db.BACKUP_DIR))
                if not files:
                    raise FileNotFoundError("No backup files available.")
                latest = os.path.join(db.BACKUP_DIR, files[-1])
                svc.trigger_restore(state["token"], latest)
                show_banner(page, f"Restored from {os.path.basename(latest)}")
                build_dashboard(page, state, on_logout_redirect)
            except Exception as ex:
                show_banner(page, format_error(ex), error=True)

        page.add(
            ft.Divider(color=PINK_PRIMARY),
            ft.Text("Database Backups & Recovery", size=17, weight=ft.FontWeight.BOLD, color=PINK_PRIMARY),
            ft.Row(
                [
                    ft.ElevatedButton("Backup Database", on_click=do_backup, bgcolor=PINK_ACCENT, color=TEXT_LIGHT),
                    ft.OutlinedButton(
                        "Restore Latest Backup", on_click=do_restore, style=ft.ButtonStyle(color=PINK_PRIMARY)
                    ),
                ]
            ),
        )

    # --- 6. Security Audit Logs (CO7 & Gate G7: Tamper-Evident HMAC Chain) ---
    if "audit:read" in perms:
        def run_verify(e) -> None:
            ok, msg = svc.run_audit_verification(state["token"])
            show_banner(page, msg, error=not ok)

        logs = svc.list_audit_logs(state["token"], limit=10)
        page.add(
            ft.Divider(color=PINK_PRIMARY),
            ft.Row(
                [
                    ft.Text("Security Audit Logs", size=17, weight=ft.FontWeight.BOLD, color=PINK_PRIMARY),
                    ft.ElevatedButton("Verify Log Integrity", on_click=run_verify, bgcolor=PINK_ACCENT, color=TEXT_LIGHT),
                ],
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            ),
            ft.DataTable(
                bgcolor=CARD_DARK,
                border=ft.border.all(1, PINK_PRIMARY),
                columns=[
                    ft.DataColumn(ft.Text("ID", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Timestamp", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Actor", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Action", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("Outcome", color=PINK_LIGHT)),
                    ft.DataColumn(ft.Text("HMAC Hash", color=PINK_LIGHT)),
                ],
                rows=[
                    ft.DataRow(
                        cells=[
                            ft.DataCell(ft.Text(str(r[0]))),
                            ft.DataCell(ft.Text(r[1])),
                            ft.DataCell(ft.Text(r[2])),
                            ft.DataCell(ft.Text(r[3])),
                            ft.DataCell(ft.Text(r[4])),
                            ft.DataCell(ft.Text(r[5][:14] + "...")),
                        ]
                    )
                    for r in logs
                ],
            ),
        )

    page.update()


# --- Application Entrypoint (Gate G8: Verified via pytest -v) ---
def main(page: ft.Page) -> None:
    setup_page(page)
    db.init_db()
    state: dict[str, str | None] = {"token": None}

    def go_login() -> None:
        build_login_screen(page, state, on_authenticated=go_dashboard)

    def go_dashboard() -> None:
        build_dashboard(page, state, on_logout_redirect=go_login)

    go_login()


if __name__ == "__main__":
    ft.app(target=main)