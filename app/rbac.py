"""
rbac.py

"""

from app.audit import log_event
from app.auth import verify_session
from app.db import DB_NAME, get_connection


#  Permission Verification CO6 / Gate G5
def has_permission(token: str, permission_code: str, db_path: str = DB_NAME) -> tuple[bool, dict]:
    session = verify_session(token, db_path)
    return (permission_code in session["permissions"]), session


def require(token: str, permission_code: str, db_path: str = DB_NAME) -> dict:
    
    allowed, session = has_permission(token, permission_code, db_path)
    if not allowed:
        conn = get_connection(db_path)
        log_event(conn, session["username"], f"Unauthorized call: {permission_code}", "DENIED")
        conn.commit()
        conn.close()
        raise PermissionError(f"Access Denied: Missing permission '{permission_code}'.")
    return session


#  Ownership & Separation of Duties Guards CO2 & CO3 / Gate G5 / PT03
def enforce_ownership(conn, session: dict, owner_user_id: int, resource_label: str) -> None:
    
    if owner_user_id != session["user_id"]:
        log_event(conn, session["username"], f"IDOR attempt on {resource_label}", "DENIED")
        conn.commit()
        raise PermissionError(f"Access Denied: You can only view your own {resource_label}.")


def enforce_separation_of_duties(conn, session: dict, creator_user_id: int, resource_label: str) -> None:
    # This Prevent the same user who recorded a transaction from approving it
    if creator_user_id == session["user_id"]:
        log_event(conn, session["username"], f"Self-approval blocked on {resource_label}", "DENIED")
        conn.commit()
        raise PermissionError(f"Separation of Duties: You cannot approve a {resource_label} that you recorded.")