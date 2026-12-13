

# auth.py - hashing, login, lockout, tokens


import os
import sqlite3
from datetime import datetime, timedelta, timezone
import bcrypt
import jwt
from dotenv import load_dotenv
from app import db as database

load_dotenv()

BCRYPT_ROUNDS = 12
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
GENERIC_AUTH_ERROR = "Invalid username or password."

_RAW_JWT_SECRET = os.environ.get("IAS_JWT_SECRET", "")
if len(_RAW_JWT_SECRET) < 32:
    raise RuntimeError("IAS_JWT_SECRET must be set and at least 32 characters long.")

JWT_SECRET = _RAW_JWT_SECRET
JWT_ALGORITHM = "HS256"
TOKEN_TTL_MINUTES = 30


def hash_password(plain: str, rounds: int = BCRYPT_ROUNDS) -> str:
    """Validate 12..72 byte password bounds and return salted bcrypt hash."""
    encoded = plain.encode("utf-8")
    if len(plain) < 12 or len(encoded) > 72:
        raise ValueError("Password must be 12 characters or more and at most 72 bytes.")
    if not any(c.isupper() for c in plain) or not any(c.isdigit() for c in plain):
        raise ValueError("Password must include at least one uppercase letter and one number.")
    return bcrypt.hashpw(encoded, bcrypt.gensalt(rounds=rounds)).decode("ascii")


def verify_password(plain: str, stored_hash: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), stored_hash.encode("ascii"))
    except ValueError:
        return False


# Constant-time dummy check when username does not exist
DUMMY_HASH = hash_password("BugBusters-Dummy-Timing-Guard-2026!")


def authenticate_user(
    conn: sqlite3.Connection, username: str, password: str, now: datetime | None = None
) -> tuple[int | None, str]:
    now = now or datetime.now(timezone.utc)
    clean_user = (username or "").strip()
    row = conn.execute(
        "SELECT id, pw_hash, active, failed, locked_until FROM users WHERE username = ?",
        (clean_user,),
    ).fetchone()

    pw_matches = verify_password(password or "", row["pw_hash"] if row else DUMMY_HASH)
    if row is None:
        database.record_audit_event(conn, None, "LOGIN", clean_user or "<empty>", "FAIL")
        conn.commit()
        return None, GENERIC_AUTH_ERROR

    is_locked = bool(row["locked_until"] and row["locked_until"] > now.isoformat())
    if is_locked or row["active"] != 1 or not pw_matches:
        attempts = row["failed"] + 1
        lock_until = (now + timedelta(seconds=30)).isoformat() if attempts >= MAX_FAILED_ATTEMPTS else None
        conn.execute(
            "UPDATE users SET failed = ?, locked_until = COALESCE(?, locked_until) WHERE id = ?",
            (attempts, lock_until, row["id"]),
        )
        database.record_audit_event(conn, row["id"], "LOGIN", clean_user, "FAIL")
        conn.commit()
        return None, GENERIC_AUTH_ERROR

    conn.execute("UPDATE users SET failed = 0, locked_until = NULL WHERE id = ?", (row["id"],))
    database.record_audit_event(conn, row["id"], "LOGIN", clean_user, "OK")
    conn.commit()
    return int(row["id"]), "Welcome."


def issue_token(user_id: int, now: datetime | None = None) -> str:
    """Issue short-lived HS256 JWT containing identity claims only (no roles)."""
    now = now or datetime.now(timezone.utc)
    claims = {
        "sub": str(user_id),
        "iat": now,
        "exp": now + timedelta(minutes=TOKEN_TTL_MINUTES),
    }
    return jwt.encode(claims, JWT_SECRET, algorithm=JWT_ALGORITHM)


def user_from_token(token: str) -> int | None:
    try:
        claims = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["exp", "sub"]},
        )
        return int(claims["sub"])
    except (jwt.InvalidTokenError, ValueError, TypeError):
        return None


def login_user(username: str, password: str) -> str:
    """UI entrypoint used by app/main.py."""
    with database.get_conn() as conn:
        user_id, message = authenticate_user(conn, username, password)
        if user_id is None:
            raise PermissionError(message)
        return issue_token(user_id)


def verify_session(token: str, conn: sqlite3.Connection | None = None) -> dict:
    """Decode identity token and load live active status, roles, and permissions from DB."""
    user_id = user_from_token(token)
    if user_id is None:
        raise PermissionError("Session expired or invalid. Please sign in again.")

    close_after = conn is None
    conn = conn or database.get_conn()
    try:
        user = conn.execute("SELECT id, username, active FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None or user["active"] != 1:
            raise PermissionError("Account inactive or unavailable.")

        role_rows = conn.execute(
            """SELECT r.name FROM roles r
               JOIN user_roles ur ON ur.role_id = r.id
               WHERE ur.user_id = ?""",
            (user_id,),
        ).fetchall()
        perm_rows = conn.execute(
            """SELECT DISTINCT p.name FROM permissions p
               JOIN role_permissions rp ON rp.permission_id = p.id
               JOIN user_roles ur ON ur.role_id = rp.role_id
               WHERE ur.user_id = ?""",
            (user_id,),
        ).fetchall()

        return {
            "user_id": int(user["id"]),
            "username": user["username"],
            "roles": [r["name"] for r in role_rows],
            "permissions": {p["name"] for p in perm_rows},
        }
    finally:
        if close_after:
            conn.close()