import os
import pytest

os.environ.setdefault("IAS_JWT_SECRET", "bug_busters_test_jwt_secret_key_32_bytes_min!")
os.environ.setdefault("IAS_HMAC_KEY", "bug_busters_test_hmac_signing_key_32_bytes!")
os.environ.setdefault("IAS_FERNET_KEY", "k9P2mX7vL4qR8nW1zB5tY0cJ6hF3gD8sA2wE9rT4uI0=")

from app import auth, db, services as svc


@pytest.fixture()
def fresh_db(tmp_path, monkeypatch):
    test_db_file = str(tmp_path / "test_rbac.db")
    monkeypatch.setattr(db, "DB_PATH", test_db_file)
    from data import seed_demo
    seed_demo.seed()
    return test_db_file


def test_vertical_privilege_escalation_blocked(fresh_db):
    care_token = auth.login_user("care_staff", "SecurePass2026!")
    with pytest.raises(svc.PermissionDenied):
        svc.approve_payment(care_token, 1)


def test_admin_reauth_required_for_user_management(fresh_db):
    owner_token = auth.login_user("owner_admin", "SecurePass2026!")
    with pytest.raises(PermissionError):
        svc.admin_create_user(
            owner_token,
            username="new_staff",
            password="ValidStaffPass2026!",
            role_name="Caretaker",
            reauth_pass="WrongOwnerPassword!",
        )
    svc.admin_create_user(
        owner_token,
        username="new_staff",
        password="ValidStaffPass2026!",
        role_name="Caretaker",
        reauth_pass="SecurePass2026!",
    )
    new_token = auth.login_user("new_staff", "ValidStaffPass2026!")
    assert auth.verify_session(new_token)["username"] == "new_staff"
