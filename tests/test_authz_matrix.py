"""
tests/test_authz_matrix.py

"""

import os
from datetime import datetime, timedelta, timezone
import pytest

os.environ.setdefault("IAS_JWT_SECRET", "bug_busters_test_jwt_secret_key_32_bytes_min!")
os.environ.setdefault("IAS_HMAC_KEY", "bug_busters_test_hmac_signing_key_32_bytes!")
os.environ.setdefault("IAS_FERNET_KEY", "k9P2mX7vL4qR8nW1zB5tY0cJ6hF3gD8sA2wE9rT4uI0=")

from app import auth, db, services as svc


@pytest.fixture()
def fresh_db(tmp_path, monkeypatch):
    test_db_file = str(tmp_path / "test_bugbusters.db")
    monkeypatch.setattr(db, "DB_PATH", test_db_file)
    from data import seed_demo
    seed_demo.seed()
    return test_db_file


MATRIX = [
    ("owner_admin", "users:manage", True),
    ("owner_admin", "tenants:contact_unmasked", True),
    ("care_staff", "maintenance:update", True),
    ("care_staff", "tenants:contact_unmasked", False),
    ("acct_staff", "payments:approve", True),
    ("acct_staff", "users:manage", False),
    ("sys_auditor", "audit:read", True),
    ("sys_auditor", "payments:approve", False),
    ("tenant_Solana", "tenants:read_own", True),
    ("tenant_Solana", "tenants:read", False),
    ("tenant_Solana", "nonexistent:perm", False),
]


@pytest.mark.parametrize("username, permission, expected", MATRIX)
def test_role_permission_matrix(fresh_db, username, permission, expected):
    with db.get_conn() as conn:
        uid = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()["id"]
        assert svc.has_permission(conn, uid, permission) is expected


def test_deactivated_user_loses_access(fresh_db):
    token = auth.login_user("acct_staff", "SecurePass2026!")
    with db.get_conn() as conn:
        conn.execute("UPDATE users SET active = 0 WHERE username = 'acct_staff'")
        conn.commit()
    with pytest.raises(PermissionError):
        auth.verify_session(token)


def test_lockout_and_generic_failure(fresh_db):
    for _ in range(auth.MAX_FAILED_ATTEMPTS):
        with pytest.raises(PermissionError, match=auth.GENERIC_AUTH_ERROR):
            auth.login_user("care_staff", "WrongPassword123!")
    # Even the valid password is rejected once locked
    with pytest.raises(PermissionError, match=auth.GENERIC_AUTH_ERROR):
        auth.login_user("care_staff", "SecurePass2026!")


def test_tenant_ownership_blocks_idor(fresh_db):
    Solana_token = auth.login_user("tenant_Solana", "SecurePass2026!")
    assert svc.view_single_tenant_balance(Solana_token, 1) == 4500.00
    with pytest.raises(svc.PermissionDenied):
        svc.view_single_tenant_balance(Solana_token, 2)


def test_separation_of_duties_on_rent_approval(fresh_db):
    acct_token = auth.login_user("acct_staff", "SecurePass2026!")
    owner_token = auth.login_user("owner_admin", "SecurePass2026!")
    # Payment ID 1 was recorded by acct_staff; acct_staff cannot self-approve
    with pytest.raises(svc.PermissionDenied):
        svc.approve_payment(acct_token, 1)
    # owner_admin can approve it
    svc.approve_payment(owner_token, 1)


def test_jwt_tamper_and_expiry_rejected(fresh_db):
    expired = auth.issue_token(1, now=datetime.now(timezone.utc) - timedelta(hours=2))
    assert auth.user_from_token(expired) is None
    assert auth.user_from_token("invalid.jwt.token") is None


def test_audit_chain_detects_tampering(fresh_db):
    auditor_token = auth.login_user("sys_auditor", "SecurePass2026!")
    ok, _ = svc.run_audit_verification(auditor_token)
    assert ok is True

    with db.get_conn() as conn:
        conn.execute("UPDATE audit_log SET outcome = 'TAMPERED' WHERE id = 1")
        conn.commit()

    ok_after, msg = svc.run_audit_verification(auditor_token)
    assert ok_after is False
    assert "ID 1" in msg