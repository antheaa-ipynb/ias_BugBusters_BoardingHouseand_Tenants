# Bug Busters — Boarding House & Tenant Access Portal (Scenario 9)

**Course:** CS 319 — Information Assurance and Security  
**Team Members:** Catangui, Lai Pauline; Hernandez, Antoinitte; Pacer, Thea Ann  

A security-hardened boarding house and tenant management portal built with Python, Flet, and SQLite that protects resident personal data, enforces role-based access control and two-person payment approvals, and preserves a tamper-evident `HMAC-SHA256` audit trail.

---

## 1. Project Track & Background

- **Selected Track:** Track A — Security-Hardened Evolution of CCCS 106 Application (Scenario 9: Boarding House and Tenants)
- **Relation to CCCS 106 Application:** Extends directly from our own CCCS 106 Boarding House and Tenants application by maintaining the same fundamental structure of boarders list, room allocation, payment process, and maintenance requests while redesigning the security architecture around CS 319 defense-in-depth principles: salted 12-round `bcrypt` authentication, Fernet column-level encryption of personal data (`tenants.contact_enc`), 5-role RBAC (`Owner`, `Accountant`, `Caretaker`, `Auditor`, `Tenant`) with two-person Separation of Duties for rent approvals, and an `HMAC-SHA256` integrity chain.

---

## 2. Problem, Protected Stakeholders & Sustainable Development Goal

- **Problem & Organization:** Small and mid-sized student/worker boarding houses routinely track boarder contact numbers, room assignments, rent payments, and maintenance issues in shared spreadsheets or unsecured local apps. Without strict access separation, field-level encryption, or tamper-evident logs, any staff member can view sensitive tenant contact details, alter or self-approve rent receipts, or erase audit trails after unauthorized changes.
- **Who It Protects & Why It Matters:** This portal protects **boarding house residents (tenants)** against unauthorized exposure of personal contact information (in alignment with the **Philippine Data Privacy Act of 2012 / RA 10173**) and protects the **boarding house owner and staff** against internal payment fraud, accidental data loss, and unauthorized account compromise.
- **Supported UN Sustainable Development Goals (SDGs):**
  - **SDG 11 — Sustainable Cities and Communities (Target 11.1: Safe and Affordable Housing):** Supports safe, accountable, and trustworthy residential management for student and worker boarders through secure maintenance tracking, transparent rent verification, and strong resident privacy protections.
  - **SDG 16 — Peace, Justice and Strong Institutions (Target 16.6: Effective, Accountable and Transparent Institutions):** Enforces accountable financial record-keeping via Separation of Duties and cryptographically verifiable audit logs.

---

## 3. Roles & Permissions Matrix

| Role | Permitted Actions & Scope | Key Restrictions (Least Privilege & SoD) |
| :--- | :--- | :--- |
| **Owner** | Full administrative oversight: manage user accounts and role assignments, view unmasked tenant contacts (`tenants:contact_unmasked`), review rent ledgers and approve payments (`rent:approve`), view full `HMAC-SHA256` audit logs, and execute database backups and restores (`backup:create`, `backup:restore`). | Cannot approve a rent payment that they themselves recorded (`recorded_by != approved_by`). |
| **Accountant** | Record rent payments (`rent:create`), view unmasked tenant billing contacts (`tenants:contact_unmasked`) for payment follow-ups, view payment histories, and approve rent payments recorded by another authorized user (`rent:approve`). | Cannot create/modify system users or roles; cannot perform database backups or restores; cannot self-approve own recorded payments. |
| **Caretaker** | View assigned boarder profiles (with **masked** contact numbers), log and update room maintenance requests (`maintenance:create`, `maintenance:update`), and record initial rent handoffs where permitted. | Cannot decrypt unmasked tenant phone numbers (`tenants:contact_unmasked` denied); cannot approve rent payments (`rent:approve` denied); cannot access backup/restore or user administration. |
| **Auditor** | Read-only compliance inspection of operational records (with **masked** tenant contacts) and verification of the `HMAC-SHA256` audit log chain (`verify_audit_chain()`). | Strictly read-only: cannot create/approve payments, modify tenants or maintenance tickets, manage users/roles, or execute backups/restores. |
| **Tenant** | View own room/tenancy status, view own rent payment receipts, and submit maintenance requests (`maintenance:create`). | Cannot view other tenants' records or contact details (`DENY_IDOR`); cannot record or approve rent payments; cannot view system-wide audit logs or admin tools. |

---

## 4. How to Run the Bug Busters Boarding House and Tenants

### Prerequisites
- **Python:** Python **3.11+** (tested on Python 3.12 / 3.13 on Windows)
- **Database Engine:** SQLite 3 (bundled with Python; creates `data/boarding_house_ias.db` automatically)

### Setup, Seeding & Launch Steps
1. **Create and activate a virtual environment:**
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   ```
2. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
3. **Configure environment variables:**
   Copy `env.example` to `.env` and populate strong secret values:
   ```powershell
   Copy-Item env.example .env
   ```
   Required variables in `.env`:
   - `IAS_JWT_SECRET` — at least 32 random characters for `HS256` session token signing
   - `IAS_FERNET_KEY` — URL-safe base64-encoded 32-byte Fernet key for `tenants.contact_enc`
   - `IAS_HMAC_KEY` — secret key used to compute `HMAC-SHA256` digests in `audit_log`
4. **Create and seed the SQLite database:**
   *(Initializes the relational schema—`users`, `roles`, `permissions`, `user_roles`, `role_permissions`, `tenants`, `rent_payments`, `maintenance_requests`, and `audit_log`—and populates fictional demo users and sample records.)*
   ```powershell
   python -m database.seed_demo
   ```
5. **Start the application:**
   ```powershell
   python -m app.main
   ```
6. **Run the tests and security scans:**
   ```powershell
   # Run unit, RBAC, SoD, crypto, audit-chain, and automated pentest suite
   python -m pytest -v

   # Run static application security testing (SAST)
   bandit -r app

   # Run dependency vulnerability audit
   pip-audit
   ```

---

## 5. Demo Accounts

All of these demo accounts are fictional personas generated by `python -m database.seed_demo`. Passwords are defined inside `database/seed_demo.py` and intentionally omitted from this README.

| Username | Assigned Role | Purpose in Demo |
| :--- | :--- | :--- |
| `owner_admin` | **Owner** | User administration, audit chain verification, backup/restore, and second-person payment approval. |
| `acct_staff` | **Accountant** | Recording/approving rent payments (SoD testing) and viewing unmasked billing contacts. |
| `care_staff` | **Caretaker** | Maintenance request updates and verification of masked tenant contact enforcement. |
| `sys_auditor` | **Auditor** | Read-only inspection of the `HMAC-SHA256` audit log chain (`verify_audit_chain()`), compliance review, and verification that an auditor cannot alter records, approve payments, or modify user roles. |
| `tenant_Solana` | **Tenant** | Boarder self-service view and horizontal privilege-escalation / IDOR denial testing. |
| `tenant_Riego` | **Tenant** | Boarder self-service view and horizontal privilege-escalation / IDOR denial testing. |

---

## 6. Known Limitations

- **Single-Node SQLite Concurrency:** SQLite is well-suited for a single-branch boarding house desktop deployment, but high-concurrency multi-branch deployments would require migrating to PostgreSQL or MySQL with row-level locking.
- **Local Secret Storage in `.env`:** Cryptographic keys (`IAS_JWT_SECRET`, `IAS_FERNET_KEY`, `IAS_HMAC_KEY`) are loaded from a local `.env` file rather than an external hardware security module (HSM) or cloud KMS; protecting host OS file permissions is therefore critical.
- **No Automated Key Rotation Workflow:** Rotating `IAS_FERNET_KEY` or `IAS_HMAC_KEY` currently requires an offline migration script to re-encrypt `tenants.contact_enc` and re-anchor the audit chain rather than automated multi-version key rotation.
- **No Multi-Factor Authentication (MFA):** Authentication relies on salted 12-round `bcrypt` passwords, complexity rules, constant-time dummy verification, and account lockout, but does not yet include TOTP/WebAuthn second-factor verification.
- **No Visible Lockout Countdown Timer in Login UI:** To prevent attackers from distinguishing a locked valid account from an unknown username (avoiding user enumeration), the login interface intentionally displays the generic `format_error()` message without exposing the remaining `locked_until` countdown timer.
- **In-Memory Session State & Latest-Only Restore UI:** The Flet client holds the active JWT in memory (`state["token"]`, cleared on window reload/close), `do_restore()` restores only the latest snapshot (`files[-1]`) from the UI, and the audit table displays the 10 most recent entries (`limit=10`) while `run_audit_verification()` validates the full chain.
- **Manual Off-Site Backup Replication:** `svc.trigger_backup()` writes consistent snapshots to the local `backups/` directory; copying snapshots to an off-site or immutable external drive relies on host-level scheduling documented in [`docs/bia_and_recovery.md`](docs/bia_and_recovery.md).

---

## 7. Sources & Acknowledgments

- **OWASP Application Security Verification Standard (ASVS v4.0):** Referenced for authentication controls, generic login error responses, session verification, and access-control enforcement patterns.
- **NIST Special Publication 800-63B (Digital Identity Guidelines):** Referenced for password length boundaries (12–72 bytes), salted password hashing, and rate-limiting / lockout defenses against online guessing.
- **Republic Act No. 10173 (Philippine Data Privacy Act of 2012) & NPC Guidelines:** Referenced for data minimization, masking personal contact numbers by default, and encrypting personally identifiable information (`tenants.contact_enc`) at rest.
- **Python `cryptography` (Fernet) Documentation (`cryptography.io`):** Used to implement authenticated symmetric encryption (`AES-128-CBC` + `HMAC-SHA256`) for field-level tenant contact protection in `app/crypto.py`.
- **PyJWT Documentation (`pyjwt.readthedocs.io`):** Used to implement short-lived `HS256` JSON Web Tokens with explicit `exp` and `sub` validation in `app/auth.py`.
- **Python `bcrypt` & `sqlite3` Standard Library Documentation:** Used for 12-round salted password hashing, constant-time dummy hash verification, `sqlite3.Row` parameterized queries, and online database snapshots (`Connection.backup()`).
- **Pytest, Bandit, and pip-audit Documentation:** Used to build the automated security regression/penetration test suite (`tests/test_pentest.py`) and run SAST and dependency vulnerability scans.

---

## 8. Recorded Demo

- **Recorded Presentation & Live Change Request (Unlisted YouTube):** `https://youtu.be/QBA1qlI3JWc`