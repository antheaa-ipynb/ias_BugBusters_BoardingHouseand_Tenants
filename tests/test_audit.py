import os
import pytest

os.environ.setdefault("IAS_JWT_SECRET", "bug_busters_test_jwt_secret_key_32_bytes_min!")
os.environ.setdefault("IAS_HMAC_KEY", "bug_busters_test_hmac_signing_key_32_bytes!")
os.environ.setdefault("IAS_FERNET_KEY", "k9P2mX7vL4qR8nW1zB5tY0cJ6hF3gD8sA2wE9rT4uI0=")

from app import db


@pytest.fixture()
def fresh_db(tmp_path, monkeypatch):
    test_db_file = str(tmp_path / "test_audit.db")
    monkeypatch.setattr(db, "DB_PATH", test_db_file)
    db.init_db()
    return test_db_file


def test_hmac_audit_chain_integrity_and_tamper_detection(fresh_db):
    with db.get_conn() as conn:
        db.record_audit_event(conn, actor_id=1, action="LOGIN", target="owner_admin", outcome="SUCCESS")
        db.record_audit_event(conn, actor_id=2, action="PAYMENT_CREATE", target="tenant:1", outcome="SUCCESS")
        conn.commit()

        ok, _ = db.verify_audit_chain(conn)
        assert ok is True

        conn.execute("UPDATE audit_log SET action = 'DELETE_ALL' WHERE id = 2")
        conn.commit()

        ok_after, msg = db.verify_audit_chain(conn)
        assert ok_after is False
        assert "ID 2" in msg
