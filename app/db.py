
# db.py


import hashlib
import hmac
import os
import shutil
import sqlite3
from datetime import datetime, timezone
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

load_dotenv()

DB_PATH = os.getenv("IAS_DB_PATH", "data/boarding_house_ias.db")
BACKUP_DIR = os.path.join(os.path.dirname(DB_PATH) or "data", "backups")

# Fail closed at startup if cryptographic keys are missing
_RAW_HMAC_KEY = os.environ.get("IAS_HMAC_KEY")
_RAW_FERNET_KEY = os.environ.get("IAS_FERNET_KEY")
if not _RAW_HMAC_KEY or not _RAW_FERNET_KEY:
    raise RuntimeError("Missing required IAS_HMAC_KEY or IAS_FERNET_KEY in environment.")

HMAC_KEY = _RAW_HMAC_KEY.encode("utf-8")
CIPHER = Fernet(_RAW_FERNET_KEY.encode("utf-8"))
GENESIS_HASH = "0" * 64


def get_conn(db_path: str | None = None) -> sqlite3.Connection:
    target = db_path or DB_PATH
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    conn = sqlite3.connect(target)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def encrypt_contact(plain_contact: str) -> str:
    return CIPHER.encrypt(plain_contact.strip().encode("utf-8")).decode("ascii")


def decrypt_contact(cipher_text: str) -> str:
    try:
        return CIPHER.decrypt(cipher_text.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return "[DECRYPTION_ERROR]"


def mask_contact(plain_contact: str) -> str:
    if plain_contact.startswith("["):
        return plain_contact
    digits = "".join(ch for ch in plain_contact if ch.isdigit())
    return f"***-***-{digits[-4:]}" if len(digits) >= 4 else "***-HIDDEN-***"


def _compute_chain_digest(
    prev_hash: str, stamp: str, actor_id: int | None, action: str, target: str, outcome: str
) -> str:
    actor_str = "" if actor_id is None else str(actor_id)
    payload = f"{prev_hash}|{stamp}|{actor_str}|{action}|{target}|{outcome}"
    return hmac.new(HMAC_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def record_audit_event(
    conn: sqlite3.Connection, actor_id: int | None, action: str, target: str = "", outcome: str = "OK"
) -> None:
    """Append a tamper-evident HMAC audit row. Never pass secrets or PII."""
    last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS_HASH
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    entry_hash = _compute_chain_digest(prev_hash, stamp, actor_id, action, target, outcome)
    conn.execute(
        """INSERT INTO audit_log (stamp, actor_id, action, target, outcome, prev_hash, entry_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (stamp, actor_id, action, target, outcome, prev_hash, entry_hash),
    )


def verify_audit_chain(conn: sqlite3.Connection) -> tuple[bool, str]:
    prev_hash = GENESIS_HASH
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    for row in rows:
        expected = _compute_chain_digest(
            prev_hash, row["stamp"], row["actor_id"], row["action"], row["target"], row["outcome"]
        )
        if row["prev_hash"] != prev_hash or not hmac.compare_digest(row["entry_hash"], expected):
            return False, f"Tampering detected at Audit Log ID {row['id']}!"
        prev_hash = row["entry_hash"]
    return True, f"Audit log verified intact ({len(rows)} entries)."


def init_db(conn: sqlite3.Connection | None = None) -> None:
    close_after = conn is None
    conn = conn or get_conn()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            pw_hash TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            failed INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT
        );

        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL
        );

        CREATE TABLE IF NOT EXISTS permissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL
        );

        CREATE TABLE IF NOT EXISTS user_roles (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
            PRIMARY KEY (user_id, role_id)
        );

        CREATE TABLE IF NOT EXISTS role_permissions (
            role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
            permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
            PRIMARY KEY (role_id, permission_id)
        );

        CREATE TABLE IF NOT EXISTS tenants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE REFERENCES users(id) ON DELETE SET NULL,
            full_name TEXT NOT NULL,
            room_number TEXT NOT NULL,
            contact_enc TEXT NOT NULL,
            balance REAL NOT NULL DEFAULT 0.0
        );

        CREATE TABLE IF NOT EXISTS rent_payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            amount REAL NOT NULL,
            recorded_by INTEGER NOT NULL REFERENCES users(id),
            approved_by INTEGER REFERENCES users(id),
            status TEXT NOT NULL DEFAULT 'Pending'
        );

        CREATE TABLE IF NOT EXISTS maintenance_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            issue TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Open'
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            stamp TEXT NOT NULL,
            actor_id INTEGER,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            outcome TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );
        """
    )
    conn.commit()
    if close_after:
        conn.close()


def create_backup() -> str:
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dest = os.path.join(BACKUP_DIR, f"bugbusters_bh_{stamp}.db")
    shutil.copy2(DB_PATH, dest)
    return dest


def restore_backup(backup_path: str) -> None:
    if not os.path.isfile(backup_path):
        raise FileNotFoundError("Backup file not found.")
    shutil.copy2(backup_path, DB_PATH)