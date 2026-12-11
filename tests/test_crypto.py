import os

os.environ.setdefault("IAS_JWT_SECRET", "bug_busters_test_jwt_secret_key_32_bytes_min!")
os.environ.setdefault("IAS_HMAC_KEY", "bug_busters_test_hmac_signing_key_32_bytes!")
os.environ.setdefault("IAS_FERNET_KEY", "k9P2mX7vL4qR8nW1zB5tY0cJ6hF3gD8sA2wE9rT4uI0=")

from app import crypto


def test_fernet_roundtrip_and_contact_masking():
    raw_phone = "0917-555-8921"
    encrypted = crypto.encrypt_field(raw_phone)
    assert encrypted != raw_phone
    assert encrypted.startswith("gAAAAAB")
    assert crypto.decrypt_field(encrypted) == raw_phone

    masked = crypto.mask_contact(raw_phone)
    assert masked.endswith("8921")
    assert "555" not in masked
