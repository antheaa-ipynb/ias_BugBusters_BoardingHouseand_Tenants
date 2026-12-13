# Security Design Document: Bug Busters Boarding House & Tenants

## 1. Scenario and Organization
* **Scenario:** Scenario 9 - Boarding House & Tenants
* **Organization:** Bug Busters Boarding House Management (Nabua, Philippines)
* **System Overview:** A desktop/local web application coded with Python, Flet, and SQLite (`data/boarding_house_ias.db`) utilized by property owners, caretakers, accountants, auditors, and tenant users for managing room allocations, rent collection, maintenance requests, user management, database backups, and secure tampering detection audit log.

## 2. Track Declaration
* **Track Selected:** Track A - Secure Desktop/Local Web Application (Python + Flet + SQLite) with Database-Backed RBAC, JWT session management using Identity Only, Symmetric Field-level encryption, and HMAC-based audit log chaining.

## 3. Security Requirements Traceability Matrix

| Req ID | Security Requirement | CIA Property | OWASP Top 10 Risk | Implementation Module |
| :--- | :--- | :--- | :--- | :--- |
| **SR-01** | Passwords are to be kept only as salted adaptive bcrypt hashes (`rounds=12`), subject to a 12–72 byte rule. | Confidentiality | A02:2021 – Cryptographic Failures | `app/auth.py` (`hash_password`) |
| **SR-02** | Failed login requests must always report a consistent error message, perform a constant-time dummy hash, and block the account for 15 minutes in case of 5 login failures. | Confidentiality, Availability | A07:2021 – Identification & Authentication Failures | `app/auth.py` (`authenticate_user`, `DUMMY_HASH`) |
| **SR-03** | Sessions are to use short-term (`30 min`) signed `HS256` JWT tokens, holding minimal identity information (`sub`, `iat`, `exp`), and re-verify active status and database permissions each time. | Confidentiality, Integrity | A07:2021 – Identification & Authentication Failures | `app/auth.py` (`issue_token`, `verify_session`) |
| **SR-04** | All service functions should use the deny-by-default authorization decorator (`@require_perm`). | Confidentiality, Integrity | A01:2021 – Broken Access Control | `app/services.py` (`@require_perm`, `has_permission`) |
| **SR-05** | The tenants can only see their own profiles, balances, payments, and maintenance information; unprivileged staff will see masked phone numbers. | Confidentiality | A01:2021 – Broken Access Control (IDOR) | `app/services.py` (`list_tenants`, `view_single_tenant_balance`) |
| **SR-06** | The rent payment approval should implement Separation of Duties (`recorded_by != approved_by`). | Integrity | A04:2021 – Insecure Design | `app/services.py` (`approve_payment`) |
| **SR-07** | The tenant contact information should be encrypted using symmetric Fernet (`AES-128-CBC + HMAC-SHA256`). | Confidentiality | A02:2021 – Cryptographic Failures | `app/db.py` (`encrypt_contact`, `decrypt_contact`) |
| **SR-08** | The security events should be logged into append-only, HMAC-SHA256 hash-chained `audit_log` with no plain-text logging of secrets. | Integrity, Accountability | A09:2021 – Security Logging & Monitoring Failures | `app/db.py` (`record_audit_event`, `verify_audit_chain`) |
| **SR-09** | All SQL statements require parameterization `?` for foreign-key constraint (`PRAGMA foreign_keys = ON`). | Integrity | A03:2021 – Injection | `app/db.py`, `app/auth.py`, `app/services.py` |
| **SR-10** | Owners are authorized to generate time-stamped SQLite backup and restoration from validated snapshot. | Availability | A05:2021 – Security Misconfiguration | `app/db.py` (`create_backup`, `restore_backup`) |

## 4. Data Classification of Each Field

| Table | Field(s) | Classification | Protection Mechanism |
| :--- | :--- | :--- | :--- |
| `users` | `id`, `username`, `active` | Internal | RBAC-restricted (`users:manage`) |
| `users` | `pw_hash` | Restricted (Secret) | Salted bcrypt (`rounds=12`); not returned to UI or logging |
| `users` | `failed`, `locked_until` | Internal | Settable only through `authenticate_user` |
| `roles`, `permissions`, `user_roles`, `role_permissions` | `id`, `name`, `user_id`, `role_id`, `permission_id` | Internal | Accessed for session validation; editable only by `Owner` after re-validation |
| `tenants` | `id`, `user_id`, `full_name`, `room_number` | Confidential (PII) | Accessed with `tenants:read` permission or ownership (`user_id == actor_id`) |
| `tenants` | `contact_enc` | Restricted (Sensitive PII) | Encrypted at rest using Fernet (`IAS_FERNET_KEY`); masked (`***-***-XXXX`) with no `tenants:contact_unmasked` permission |
| `tenants` | `balance` | Confidential (Financial) | Owner/accountant/auditor/owning tenant scope |
| `rent_payments` | `id`, `tenant_id`, `amount`, `recorded_by`, `approved_by`, `status` | Confidential (Financial) | Dual-signoff process (`recorded_by != approved_by`) |
| `maintenance_requests` | `id`, `tenant_id`, `issue`, `status` | Internal / Confidential | Staff or requesting tenant scope |
| `audit_log` | `id`, `stamp`, `actor_id`, `action`, `target`, `outcome`, `prev_hash`, `entry_hash` | Restricted (Integrity) | HMAC chain (`IAS_HMAC_KEY`); visible only to `audit:read` role |

## 5. Architecture and Data Model

+-------------------------------------------------------------------+
|                     Presentation Layer (app/main.py)              |
|      Flet UI (Desktop / Local Web) — Draws controls as authorized  |
+---------------------------------+---------------------------------+
| JWT (token) sent
v
+-------------------------------------------------------------------+
|           Authentication and Session Layer (app/auth.py)           |
|  Bcrypt Passwords | 5-strike Lockout | HS256 Token | Real-time DB  |
+---------------------------------+---------------------------------+
| Valid session dictionary
v
+-------------------------------------------------------------------+
|          Services and Enforcement Layer (app/services.py)          |
|  @require_perm (Default Deny) | Anti-Idor | SoD | Admin Checks    |
+---------------------------------+---------------------------------+
| Parametrized SQL + Cryptography
v
+-------------------------------------------------------------------+
|          Data and Cryptography Layer (app/db.py + SQLite)         |
|   9 relational tables | Fernet contact encryption | HMAC log       |
+-------------------------------------------------------------------+

**Database Schema (`app/db.py`):**
* **Identity & RBAC:** `users`, `roles`, `permissions`, `user_roles`, `role_permissions`
* **Domain Data:** `tenants`, `rent_payments`, `maintenance_requests`
* **Audit & Logging:** `audit_log` (combination of `prev_hash` and `entry_hash` to create hash chain from `GENESIS_HASH = "0" * 64`)

## 6. Permission Matrix (All 5 Roles vs. All Permissions)

| Permission | Owner (`owner_admin`) | Caretaker (`care_staff`) | Accountant (`acct_staff`) | Auditor (`sys_auditor`) | Tenant (`tenant_*`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `tenants:read`            | Yes | Yes | Yes | Yes | No |
| `tenants:read_own`        | No | No | No | No | Yes |
| `tenants:contact_unmasked`| Yes | No (Masked) | Yes | No (Masked) | Own Only |
| `tenants:create`          | Yes | No | No | No | No |
| `tenants:update`          | Yes | Yes | No | No | No |
| `tenants:delete`          | Yes | No | No | No | No |
| `payments:read`           | Yes | No | Yes | Yes | No |
| `payments:read_own`       | No | No | No | No | Yes |
| `payments:create`         | Yes | No | Yes | No | No |
| `payments:update`         | Yes | No | Yes | No | No |
| `payments:approve`        | Yes | No | Yes | No | No |
| `payments:delete`         | Yes | No | No | No | No |
| `maintenance:read`        | Yes | Yes | No | Yes | No |
| `maintenance:read_own`    | No | No | No | No | Yes |
| `maintenance:create`      | No | No | No | No | Yes |
| `maintenance:update`      | Yes | Yes | No | No | No |
| `maintenance:delete`      | Yes | No | No | No | No |
| `users:manage`            | Yes | No | No | No | No |
| `system:backup`           | Yes | No | No | No | No |
| `audit:read`              | Yes | No | No | Yes | No |

## 7. Ownership and Separation of Duties (SoD)
* **Ownership (Anti-IDOR):** Users who have only `tenants:read_own`, `payments:read_own`, or `maintenance:read_own` permissions are blocked at SQL query level (`WHERE t.user_id = ?`) and additionally checked in `view_single_tenant_balance()` (`row["user_id"] == session["user_id"`). Cross-tentant queries lead to logging of `DENY_IDOR` and raise `PermissionDenied` exception.
* **Field-level masking:** Caretakers and Auditors, who do not have `tenants:contact_unmasked`, get `***-***-XXXX` value after invoking `database.mask_contact()`.
* **Separation of duties (SoD):** In `approve_payment()` function the check for `pay["recorded_by"] != actor_id` is made. The person, who recorded rent payment, is not allowed to approve this payment; such attempt is logged as `DENY_SOD` and raises `PermissionDenied` exception.
* **Admin Safeguard:** For admin mutations (`admin_create_user`, `admin_change_user_role`, `admin_reset_password`, `admin_set_user_active`) live password re-authentication (`_verify_admin_reauth`) is used, and it is prohibited for an Owner to deactivate his/her account and to remove last active Owner.

## 8. Access Control Model Implemented and the Reasons
* **Model:** **Role-Based Access Control (RBAC)** with **Attribute Ownership Checks (ABAC)** for self-service tenants and **Separation of Duties (SoD)** for financial approval procedures.
* **Reasoning:** The boarding house activities are split into five roles (Owner, Caretaker, Accountant, Auditor, Tenant). Keeping the roles and permissions in normalized SQLite tables (`roles`, `permissions`, `user_roles`, `role_permissions`) makes the program free from fragile `if role == "admin"` conditions, applies the principle of least privilege, and provides runtime revocation of permissions without changing the source code.

## 9. Authentication, Sessions and Encryption
* **Authentication (`app/auth.py`):** Passwords should be between 12 and 72 UTF-8 bytes and be hashed using `bcrypt.gensalt(rounds=12)`. Even non-existing usernames have to pass `verify_password()` function by providing `DUMMY_HASH`. After five failed login attempts, a `locked_until` timestamp of 15 minutes will be added.
* **Sessions (`app/auth.py`):** `issue_token()` function signs an `HS256` JSON Web Token with only `sub`, `iat` and `exp` fields (`+30 minutes` expiration time). There are no roles or permissions in the token itself. During each activity, `verify_session()` checks the token, and then requests from the SQLite database `users.active == 1` and current roles/permissions.
* **Encryption & Keys (`app/db.py`, `app/auth.py`):** Three secrets are read in from the `.env` file / environment variables on load of the modules. If any of the keys are not present or shorter than necessary, the application fails closed with a `RuntimeError`.