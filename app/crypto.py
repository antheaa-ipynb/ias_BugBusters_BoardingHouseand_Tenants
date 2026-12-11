"""
================================================================================
crypto.py
under app
================================================================================
"""
import os
import re
import bcrypt
from cryptography.fernet import Fernet


# ==============================================================================
# CO5 / GATE G3: FAIL-CLOSED ENVIRONMENT & SECRET KEY MANAGEMENT
# ==============================================================================
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_dotenv_if_present(env_path: str | None = None) -> None:

    """[CO5]: Loads key=value pairs from .env at the project root into os.environ if not already set."""

    if env_path is None:
        env_path = os.path.join(PROJECT_ROOT, ".env")
    if not os.path.exists(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())


def get_required_secrets() -> tuple[str, bytes, bytes]:

    """[CO5 | Gate G3]: Reads required cryptographic keys from environment variables; fails closed if missing."""

    _load_dotenv_if_present()
    jwt_secret = os.environ.get("IAS_JWT_SECRET", "").strip()
    fernet_key = os.environ.get("IAS_FERNET_KEY", "").strip()
    hmac_key = os.environ.get("IAS_HMAC_KEY", "").strip()

    if not jwt_secret or not fernet_key or not hmac_key:
        raise RuntimeError(
            "FATAL SECURITY CONFIGURATION: IAS_JWT_SECRET, IAS_FERNET_KEY, and IAS_HMAC_KEY "
            "must be set in environment variables or .env before starting the system."
        )
    return jwt_secret, fernet_key.encode("utf-8"), hmac_key.encode("utf-8")


# Its Initialize cryptographic keys and symmetric cipher at startup (fail-closed)
JWT_SECRET, FERNET_KEY, HMAC_KEY = get_required_secrets()
CIPHER = Fernet(FERNET_KEY)


# ==============================================================================
# CO1 & CO7 | PT08: FIELD-LEVEL ENCRYPTION AT REST & DATA PRIVACY MASKING
# ==============================================================================
def encrypt_field(plain_text: str) -> str:
    """[CO1 / CO7 | PT08]: Encrypts sensitive personal data at rest using Fernet (RA 10173 compliance)."""
    return CIPHER.encrypt(plain_text.encode("utf-8")).decode("utf-8")


def decrypt_field(cipher_text: str) -> str:
    """[CO1]: Decrypts Fernet-encrypted fields; fails closed on ciphertext tampering."""
    try:
        return CIPHER.decrypt(cipher_text.encode("utf-8")).decode("utf-8")
    except Exception:
        return "[DECRYPTION_ERROR]"


def mask_contact(plain_contact: str) -> str:
    """[CO1 / CO5]: Masks sensitive contact numbers for roles lacking tenants:read_unmasked."""
    if len(plain_contact) >= 4:
        return f"****-***-{plain_contact[-4:]}"
    return "****"


# ==============================================================================
# CO1 & CO7 | GATE G1 | PT08: PASSWORD POLICY ENFORCEMENT & BCRYPT HASHING
# ==============================================================================
COMMON_PASSWORDS = {
    "password1234", "123456789012", "qwertyuiop12", "boarding1234",
    "admin1234567", "letmein12345", "welcome12345", "tenant123456",
}


def validate_password_policy(password: str) -> None:
    """[CO7 | Gate G1]: Enforces 12-char minimum, 72-byte bcrypt ceiling, complexity, and blocklist."""
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password exceeds 72-byte bcrypt limit.")
    if password.lower() in COMMON_PASSWORDS:
        raise ValueError("Password is too common and is blocked by policy.")
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        raise ValueError("Password must contain both letters and numbers.")


def hash_password(password: str, enforce_policy: bool = True) -> str:
    """[CO1 | Gate G1 | PT08]: Hashes a password using salted bcrypt (cost factor 12)."""
    if enforce_policy:
        validate_password_policy(password)
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    """[Gate G1]: Verifies a plaintext password against a stored bcrypt hash."""
    if not password or len(password.encode("utf-8")) > 72:
        return False
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))