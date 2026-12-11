import os

os.environ.setdefault("IAS_JWT_SECRET", "bug_busters_test_jwt_secret_key_32_bytes_min!")
os.environ.setdefault("IAS_HMAC_KEY", "bug_busters_test_hmac_signing_key_32_bytes!")
os.environ.setdefault("IAS_FERNET_KEY", "k9P2mX7vL4qR8nW1zB5tY0cJ6hF3gD8sA2wE9rT4uI0=")

from app import main


def test_app_entrypoint_is_callable():
    assert callable(main.main)
    assert callable(main.build_login_screen)
    assert callable(main.build_dashboard)
