import os
from datetime import datetime, timedelta, timezone
import pytest

os.environ.setdefault("IAS_JWT_SECRET", "bug_busters_test_jwt_secret_key_32_bytes_min!")
os.environ.setdefault("IAS_HMAC_KEY", "bug_busters_test_hmac_signing_key_32_bytes!")
os.environ.setdefault("IAS_FERNET_KEY", "k9P2mX7vL4qR8nW1zB5tY0cJ6hF3gD8sA2wE9rT4uI0=")

from app import auth, crypto, db


@pytest.fixture()
def fresh_db(tmp_path, monkeypatch):
    test_db_file = str(tmp_path / "test_auth.db")
    monkeypatch.setattr(db, "DB_PATH", test_db_file)
    from data import seed_demo
    seed_demo.seed()
    return test_db_file


def test_bcrypt_hashing_and_policy():
    with pytest.raises(ValueError):
        crypto.validate_password_policy("short123")
    hashed = auth.hash_password("ValidStrongPass2026!")
    assert hashed.startswith("$2b$")
    assert auth.verify_password("ValidStrongPass2026!", hashed) is True
    assert auth.verify_password("WrongPass2026!", hashed) is False


def test_login_and_jwt_lifecycle(fresh_db):
    token = auth.login_user("owner_admin", "SecurePass2026!")
    uid = auth.user_from_token(token)
    assert isinstance(uid, int)
    session = auth.verify_session(token)
    assert session["username"] == "owner_admin"


def test_expired_and_malformed_jwt_rejected():
    expired = auth.issue_token(1, now=datetime.now(timezone.utc) - timedelta(hours=1))
    assert auth.user_from_token(expired) is None
    assert auth.user_from_token("not.a.valid.jwt") is None
