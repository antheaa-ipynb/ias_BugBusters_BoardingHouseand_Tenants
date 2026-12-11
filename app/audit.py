"""
app/audit.py
"""

import hashlib
import hmac
import sqlite3
from datetime import datetime, timezone
from app.crypto import HMAC_KEY


def compute_log_hmac(prev_hash: str, timestamp: str, actor: str, action: str, outcome: str) -> str:
    # Chain the previous entry's hash into the current payload so edits break the signature
    payload = f"{prev_hash}|{timestamp}|{actor}|{action}|{outcome}".encode("utf-8")
    return hmac.new(HMAC_KEY, payload, hashlib.sha256).hexdigest()


def log_event(conn: sqlite3.Connection, actor: str, action: str, outcome: str) -> None:
    cur = conn.cursor()

    # Grab the last hash in the table to link the new log entry
    cur.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
    row = cur.fetchone()
    prev_hash = row[0] if row else "GENESIS_BLOCK"

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    entry_hash = compute_log_hmac(prev_hash, ts, actor, action, outcome)

    cur.execute(
        "INSERT INTO audit_logs (timestamp, actor, action, outcome, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?)",
        (ts, actor, action, outcome, prev_hash, entry_hash),
    )


# Alias kept so existing calls to log_audit() still work
log_audit = log_event


def verify_chain(db_path: str) -> tuple[bool, str]:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("SELECT id, timestamp, actor, action, outcome, prev_hash, entry_hash FROM audit_logs ORDER BY id ASC")
    rows = cur.fetchall()
    conn.close()

    expected_prev = "GENESIS_BLOCK"
    for row in rows:
        log_id, ts, actor, action, outcome, prev_hash, entry_hash = row

        # Check linkage to catch deleted or reordered rows
        if prev_hash != expected_prev:
            return False, f"Chain broken at Log ID {log_id}: prev_hash mismatch (possible row deletion)."

        # Recompute HMAC in constant time to catch modified fields
        recomputed = compute_log_hmac(prev_hash, ts, actor, action, outcome)
        if not hmac.compare_digest(recomputed, entry_hash):
            return False, f"Tampering detected at Log ID {log_id}: invalid HMAC signature."

        expected_prev = entry_hash

    return True, f"Verified {len(rows)} audit log entries intact."