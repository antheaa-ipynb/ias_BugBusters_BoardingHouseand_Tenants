import os
import pytest

os.environ.setdefault("IAS_JWT_SECRET", "bug_busters_test_jwt_secret_key_32_bytes_min!")
os.environ.setdefault("IAS_HMAC_KEY", "bug_busters_test_hmac_signing_key_32_bytes!")
os.environ.setdefault("IAS_FERNET_KEY", "k9P2mX7vL4qR8nW1zB5tY0cJ6hF3gD8sA2wE9rT4uI0=")

from app import auth, db, services as svc


@pytest.fixture()
def fresh_db(tmp_path, monkeypatch):
    test_db_file = str(tmp_path / "test_backup.db")
    monkeypatch.setattr(db, "DB_PATH", test_db_file)
    monkeypatch.setattr(db, "BACKUP_DIR", str(tmp_path / "backups"))
    from data import seed_demo
    seed_demo.seed()
    return test_db_file


def test_backup_and_restore_recovery(fresh_db):
    owner_token = auth.login_user("owner_admin", "SecurePass2026!")
    backup_file = svc.trigger_backup(owner_token)
    assert os.path.exists(backup_file)

    with db.get_conn() as conn:
        conn.execute("DELETE FROM tenants")
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM tenants").fetchone()[0] == 0

    svc.trigger_restore(owner_token, backup_file)
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM tenants").fetchone()[0] >= 1
