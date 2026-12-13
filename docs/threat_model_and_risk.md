# Threat Model and Risk Register

**System:** Bug Busters Boarding House & Tenants — Secure Access Control Portal 
**Track:** A — Python + Flet + SQLite, DB-backed RBAC, identity-only JWT sessions, Fernet field encryption, HMAC-chained audit log
**Team:** Catangui, Lai Pauline | Hernandez, Antoinitte | Pacer, Thea Ann
**Version:** 1.0 — December 9, 2026
**Method:** asset inventory → data flow diagram with trust boundaries → STRIDE per boundary → 5×5 risk register with a proving test for every risk
**Evidence base:** source in `app/`; `29 passed` pytest run; `security/bandit_report.txt`; `security/pip_audit.txt`; backup/restore test in `docs/bia_and_recovery.md`


## 1. Scope and assumptions

* **Deployment assumed:** one host at one boarding house, run as a desktop app (`app/main.py`) or a local web app (`app/web.py`, port 8550). It is **not** designed to be exposed to the Internet.
* **Users:** Owner, Caretaker, Accountant, Auditor, Tenant (5 roles, permissions stored in SQLite tables).
* **Attacker profiles considered:**
  1. Outsider who can reach the login screen
  2. Curious or malicious tenant
  3. Careless or malicious staff member (insider)
  4. Local OS user or malware that can read or write files on the host
  5. Compromised third-party package (supply chain)
* **Out of scope:** physical theft of the whole machine, network-level DDoS, social engineering of the Owner (covered by policy training in `policy_and_compliance.md`).
* **Rating basis:** risks are rated as if the system were used for real operations, not only for the class demo.

---

## 2. Assets

| ID | Asset | Where it lives | Classification | Priority (C / I / A) | Why it matters |
| :--- | :--- | :--- | :--- | :---: | :--- |
| A1 | Tenant personal data: `full_name`, `room_number`, `contact_enc` | `tenants` table | Confidential; contact number = Restricted | C high | Privacy (RA 10173), harassment and identity-fraud risk |
| A2 | Financial data: `balance`, `rent_payments` | `tenants`, `rent_payments` | Confidential | I high | Income, disputes, fraud |
| A3 | Credentials: `pw_hash`, `failed`, `locked_until` | `users` table | Restricted | C high | Account takeover |
| A4 | Cryptographic secrets: `IAS_JWT_SECRET`, `IAS_FERNET_KEY`, `IAS_HMAC_KEY` | `.env` / environment | Restricted | C, I, A high | Forge tokens or audit entries; losing the Fernet key makes all contact numbers unrecoverable |
| A5 | Audit log (HMAC hash chain) | `audit_log` table | Restricted (integrity) | I high | Accountability and breach investigation |
| A6 | RBAC data: `roles`, `permissions`, `user_roles`, `role_permissions` | 4 tables | Internal | I high | Defines who can do what |
| A7 | Database file and backups | `data/boarding_house_ias.db`, `data/backups/*.db` | Restricted (contains A1–A3, A5, A6) | A high | One file holds everything |
| A8 | Session tokens (JWT, 30 min) | Process memory (`state["token"]`) | Restricted, short-lived | C | Impersonation while valid |
| A9 | Maintenance requests (free text) | `maintenance_requests` | Internal / Confidential | I medium | Operations; may contain personal details |
| A10 | Application code and dependencies | `app/`, `requirements.txt` | Internal | I high | A tampered package runs with full access to A1–A8 |

---

## 3. Data flow diagram and trust boundaries

Zones are the boxes. A **trust boundary** is the line a flow crosses between two zones: TB1 is crossed by flow F1, TB2 by F2, and so on.

```mermaid
flowchart LR
    subgraph EXT["Z0 - Untrusted: users, their devices, attackers"]
        U1["Owner / Caretaker / Accountant / Auditor"]
        U2["Tenant"]
        ATK["Attacker or malicious insider"]
    end

    subgraph TB1["Z1 - Presentation: Flet UI (app/main.py, app/web.py)"]
        UI["Flet UI<br/>login and dashboards<br/>JWT kept in memory"]
    end

    subgraph TB2["Z2 - Enforcement: same host process"]
        AUTH["auth.py<br/>bcrypt, lockout, JWT HS256"]
        SVC["services.py<br/>@require_perm, ownership, SoD"]
    end

    subgraph TB3["Z3 - Data layer (app/db.py)"]
        DBL["db.py<br/>parameterized SQL, Fernet, HMAC audit chain"]
    end

    subgraph TB4["Z4 - Host filesystem (OS access control)"]
        SQL[("SQLite DB<br/>9 tables incl. audit_log")]
        BK[("data/backups/*.db")]
        ENV["env file<br/>JWT secret, Fernet key, HMAC key"]
    end

    subgraph TB5["Z5 - Supply chain"]
        PYPI["PyPI packages<br/>bcrypt, PyJWT, cryptography, flet"]
    end

    U1 -->|"F1 credentials and requests"| UI
    U2 -->|"F1 credentials and requests"| UI
    ATK -.->|"F1 attacks"| UI
    UI -->|"F2 login"| AUTH
    UI -->|"F2 token plus action"| SVC
    SVC -->|"F2 verify session"| AUTH
    AUTH -->|"F3 SQL"| DBL
    SVC -->|"F3 SQL, encrypt, decrypt"| DBL
    DBL -->|"F4 read and write"| SQL
    DBL -->|"F4 backup and restore"| BK
    ENV -->|"F4 secrets at startup"| AUTH
    ENV -->|"F4 secrets at startup"| DBL
    PYPI -.->|"F5 pip install"| AUTH
    PYPI -.->|"F5 pip install"| UI
```

| Boundary | Separates | Flow | Data crossing | Key rule |
| :--- | :--- | :---: | :--- | :--- |
| **TB1** | Z0 users ↔ Z1 UI | F1 | Usernames, passwords, form inputs, displayed records | Treat all input as hostile; show only what the role may see |
| **TB2** | Z1 UI ↔ Z2 enforcement | F2 | JWT plus requested action | The UI is **not** a security boundary; every service call re-checks |
| **TB3** | Z2 enforcement ↔ Z3 data layer | F3 | Parameterized SQL, plaintext contact before encryption | Only verified session identity reaches the data layer |
| **TB4** | Z3 data layer ↔ Z4 host filesystem | F4 | DB file, backups, `.env` secrets | Protected by OS permissions, not by the app |
| **TB5** | Z5 third-party code ↔ Z1/Z2 | F5 | Installed packages run in-process | Pin, scan and review dependencies |

---

## 4. STRIDE analysis per boundary

*Gap column:* a risk ID (e.g. R-02) points to the register in section 5. "—" means no material gap found.

### TB1 — Users ↔ Presentation (F1)

| STRIDE | Threat | Existing control | Gap |
| :---: | :--- | :--- | :---: |
| **S** | Log in as someone else by guessing or reusing passwords | bcrypt (cost 12), generic error, dummy hash, 5-strike lockout | R-01, R-02 |
| **T** | Malicious input (SQL payloads, bad numbers) | Parameterized SQL; service-side checks (positive amounts, required fields) | R-11 |
| **R** | User denies a login or action | Every login (OK/FAIL) and data change is written to the audit log with actor ID | R-06 |
| **I** | Learn valid usernames, or read another tenant's data | Same message for unknown user and wrong password; ownership filter in SQL | R-02, R-04 |
| **D** | Lock out real users or flood the login | 15-minute lock after 5 failures | R-09 |
| **E** | Reach admin functions from a low-privilege account | Services re-check permission server-side; hidden buttons are cosmetic only | R-04 |

### TB2 — Presentation ↔ Enforcement (F2)

| STRIDE | Threat | Existing control | Gap |
| :---: | :--- | :--- | :---: |
| **S** | Forged or stolen session token | HS256, secret ≥ 32 chars (fails closed), 30-minute expiry | R-03 |
| **T** | Edit token claims to gain a role | Token carries only `sub`, `iat`, `exp`; roles and permissions are read live from the DB | — |
| **R** | Privileged action with no trace | Each service writes an audit event; denials are logged (`DENY`, `DENY_IDOR`, `DENY_SOD`) | R-06 |
| **I** | Token or PII leaks into logs or screens | No secrets in audit rows; contacts masked for roles without `tenants:contact_unmasked` | R-04, R-07 |
| **D** | Burn CPU with repeated bcrypt checks | Accepted: single-host, small user base | R-09 |
| **E** | Call a service function directly (e.g. Caretaker → `approve_payment`) | `@require_perm` deny-by-default; SoD check inside `approve_payment` | R-04, R-05 |

### TB3 — Enforcement ↔ Data layer (F3)

| STRIDE | Threat | Existing control | Gap |
| :---: | :--- | :--- | :---: |
| **S** | Write audit entries under another actor | `actor_id` comes from the verified session, never from user input | — |
| **T** | SQL injection or illegal row changes | `?` placeholders everywhere, `PRAGMA foreign_keys = ON` | R-11 |
| **R** | Silent history edits | HMAC chain detects edited rows; **does not** detect deleted newest rows | R-06 |
| **I** | Over-sharing data from queries | `read_own` permissions filter in SQL; masking applied server-side before display | R-04 |
| **D** | Cascade deletes wipe related records | `tenants` delete cascades to payments and maintenance | R-16 |
| **E** | Change role/permission data | Admin functions need `users:manage` plus password re-authentication | R-13 |

### TB4 — Data layer ↔ Host filesystem (F4)

| STRIDE | Threat | Existing control | Gap |
| :---: | :--- | :--- | :---: |
| **S** | Swap in a fake DB or fake "backup" | None: `restore_backup()` accepts any file path | R-10 |
| **T** | Edit the SQLite file directly (bypassing the app) | Audit-row edits are detected; edits to `balance`, `rent_payments`, roles are **not** | R-06, R-07 |
| **R** | Restore or backup with no trace | `DB_BACKUP` / `DB_RESTORE` audited; but a restore discards audit rows written after the backup | R-10 |
| **I** | Copy the DB, a backup, or `.env` | Contact numbers are Fernet-encrypted; everything else is plaintext; keys sit beside the data | R-07, R-08 |
| **D** | Delete or corrupt the DB, disk failure, ransomware | Manual Owner-only backups, stored on the same disk | R-10 |
| **E** | Local OS user reads secrets or writes the DB | Relies entirely on OS file permissions | R-08 |

### TB5 — Supply chain ↔ Application (F5)

| STRIDE | Threat | Existing control | Gap |
| :---: | :--- | :--- | :---: |
| **S** | Typosquatted or malicious package | 49 pinned versions in `requirements.txt` | R-12 |
| **T** | Package tampered in transit | Version pins only; no hash pinning | R-12 |
| **R** | Cannot tell which versions ran | Pinned `requirements.txt` is the record | — |
| **I** | Dependency reads secrets from the environment | Same process memory as keys; reviewed via `pip-audit` | R-12, R-08 |
| **D** | Vulnerable library crashes the app | `pip-audit`: no known vulnerabilities (Dec 8, 2026) | R-12 |
| **E** | Library flaw gives code execution | `bandit` (0 Medium/High) and `pip-audit` | R-12 |

---

## 5. Risk register

**Scoring.** Likelihood (L) and Impact (I) are each 1–5, rated *before* the control. **Score = L × I.** Bands: **Low** 1–4 · **Medium** 5–9 · **High** 10–16 · **Critical** 20–25. "Residual" is the rating after the control as it works **today**.

**Test legend.** **EXISTS** = automated test or tool run that passes today (pytest: 29 passed). **PARTIAL** = covers part of the risk. **PROPOSED** = not written yet; the assertion is specified in section 6.

| ID | Risk (STRIDE) | L | I | Score | Treatment | Control (what protects us) | Test that proves it | Residual |
| :--- | :--- | :-: | :-: | :--- | :--- | :--- | :--- | :---: |
| **R-01** | **Credential guessing / brute force** (S): attacker tries passwords against known usernames | 4 | 4 | 16 High | Mitigate — done | bcrypt cost 12; one generic error and a dummy hash for unknown users (`auth.authenticate_user`); 15-min lock after 5 failures; failed logins audited | **EXISTS** `test_lockout_and_generic_failure`, `test_pt01_sqli_login_bypass_blocked` | Medium |
| **R-02** | **Weak, shared and published passwords** (S/E): `auth.hash_password` checks length only (12–72 bytes); the blocklist/letters+digits rules sit in `crypto.validate_password_policy`, which the app never calls; all 6 seeded accounts share one password that appears in `env.example` and in the tests; the login screen lists every demo username and role | 5 | 4 | 20 Critical | Mitigate — **OPEN** | Partial: length rule + bcrypt. Fix: call the policy inside `auth.hash_password`; force unique passwords before go-live; remove the demo list from the login screen | **PARTIAL** `test_bcrypt_hashing_and_policy` (tests `crypto.py`, not the live path). **PROPOSED** `test_weak_password_rejected` — on Dec 9, 2026 `aaaaaaaaaaaa` and `password1234` were accepted | **High** until fixed |
| **R-03** | **Session token theft or replay** (S/I): logout only clears the client copy; there is no server-side revocation list, so a stolen token works for up to 30 min unless the account is deactivated | 3 | 4 | 12 High | Mitigate — done | HS256; secret ≥ 32 chars, fails closed; 30-min `exp`; identity-only claims; live `active` + permission lookup on every call | **EXISTS** `test_jwt_tamper_and_expiry_rejected`, `test_expired_and_malformed_jwt_rejected`, `test_deactivated_user_loses_access`, `test_login_and_jwt_lifecycle` | Medium |
| **R-04** | **Broken access control** (E/I): vertical escalation or IDOR across tenants | 3 | 5 | 15 High | Mitigate — done | Roles and permissions in tables; `@require_perm` deny-by-default on every service; SQL ownership filter and `DENY_IDOR`; masked contacts | **EXISTS** `test_role_permission_matrix` (11 cases), `test_vertical_privilege_escalation_blocked`, `test_tenant_ownership_blocks_idor`, `test_pt03_idor_and_sod_enforced` | Low |
| **R-05** | **Rent-payment fraud by an insider** (T/R): one person records and approves; the Owner can edit pending payments and delete *any* payment, including Approved ones, leaving the tenant balance reduced | 3 | 4 | 12 High | Mitigate — partly | Separation of duties (`recorded_by != approved_by`, logged `DENY_SOD`); approved payments cannot be edited; all changes audited | **EXISTS** `test_separation_of_duties_on_rent_approval`, `test_pt03_idor_and_sod_enforced`. **PROPOSED** `test_approved_payment_cannot_be_deleted` | Medium (collusion of two users is not prevented) |
| **R-06** | **Audit-log tampering or truncation** (T/R): an edited row is detected, but deleting the newest rows leaves a valid chain (reproduced: deleting the last 2 rows → "verified intact"); a holder of the HMAC key can forge entries; restoring an older DB drops later entries | 3 | 4 | 12 High | Mitigate — partly | HMAC-SHA256 chain over `prev_hash` + fields; `verify_audit_chain` available to Owner and Auditor; no secrets or PII in rows | **EXISTS** `test_hmac_audit_chain_integrity_and_tamper_detection`, `test_audit_chain_detects_tampering`. **PROPOSED** `test_audit_tail_truncation_detected` (needs a periodic external copy of the last hash and row count) | Medium |
| **R-07** | **Personal data read from the DB file or a backup** (I): only `contact_enc` is encrypted; names, rooms, balances, maintenance text, usernames and bcrypt hashes are readable by anyone who copies the file; backups are unencrypted | 3 | 4 | 12 High | Mitigate — partly | Fernet on contact numbers; role-based masking; Owner-only backup. Fix: disk encryption (e.g. BitLocker), folder permissions, encrypt off-site copies | **EXISTS** `test_pt02_raw_sqlite_pii_is_encrypted` (covers contact numbers only) → **PARTIAL** | Medium |
| **R-08** | **Secret exposure or loss** (I/D/E): JWT, Fernet and HMAC keys sit together in `.env`, next to the DB and backups; `.env` was inside the submitted zip; the `env.example` Fernet key is identical to the test key; losing the Fernet key makes every contact number unrecoverable; leaked JWT/HMAC keys allow forged tokens or audit entries | 3 | 5 | 15 High | Mitigate — partly | Fail-closed startup (`RuntimeError` if a key is missing or short); no secrets in code (bandit B105–B107 clean); `.env` ignored by Git per dev log (no `.gitignore` in the zip) | **EXISTS** `security/bandit_report.txt` (0 Medium/High, 1 Low false positive). **PROPOSED** `test_startup_fails_without_secrets`; manual check `git ls-files .env` returns nothing | Medium |
| **R-09** | **Lockout abuse / denial of service** (D): anyone who knows a username (they are on the login screen) can lock `owner_admin` for 15 min with 5 bad logins (reproduced) | 4 | 3 | 12 High | **Accept** | The lock is temporary and self-clearing; failures are audited and reviewed weekly (policy). Accepted: local network, short lock, limited impact | **PARTIAL** `test_lockout_and_generic_failure` (proves the lock, not abuse resistance) | Medium (accepted) |
| **R-10** | **Data loss and failed recovery** (D/T): backups are manual, on the same disk, unencrypted and never integrity-checked; `restore_backup()` accepts any file (a non-database file was accepted and broke the DB until re-restored); the UI restores the "latest" file with no confirmation or pre-restore copy; audit rows written after the backup are lost on restore | 3 | 5 | 15 High | Mitigate — **OPEN** | Owner-only (`system:backup`); timestamped copies; `DB_BACKUP` / `DB_RESTORE` audited; restore test with evidence | **EXISTS** `test_backup_and_restore_recovery`; `restore_test.py` 8/8 checks (see `bia_and_recovery.md` §7). **PROPOSED** `test_restore_rejects_invalid_backup` | **High** until validation and an off-disk copy exist |
| **R-11** | **SQL injection** (T/I/E) | 2 | 5 | 10 High | Mitigate — done | Every query uses `?` placeholders; `PRAGMA foreign_keys = ON`; no string-built SQL in `app/` | **EXISTS** `test_pt01_sqli_login_bypass_blocked`; bandit B608 clean | Low |
| **R-12** | **Vulnerable or malicious dependency** (T/E): `pip-audit` once flagged `oauthlib` and `pip` | 3 | 4 | 12 High | Mitigate — done | 49 pinned versions; flagged packages upgraded; re-scan clean | **EXISTS** `security/pip_audit.txt` ("No known vulnerabilities found", Dec 8, 2026). **PROPOSED** re-run before every release; hash-pin with `--require-hashes` | Low–Medium |
| **R-13** | **Last Owner demoted or locked out** (E/D): a role change has no "last Owner" check (reproduced: Owner changed their own role and 0 Owners remained). `system:backup` and `users:manage` are Owner-only, so nobody could manage users or restore. `security_design.md` §7 says this is prevented; the code only blocks self-*deactivation* | 2 | 4 | 8 Medium | Mitigate — **OPEN** | Password re-authentication on admin changes (`_verify_admin_reauth`); self-deactivation blocked; `ROLE_CHANGE` audited | **PARTIAL** `test_admin_reauth_required_for_user_management`. **PROPOSED** `test_cannot_demote_last_owner` | Medium |
| **R-14** | **Plain-HTTP web mode exposed to a network** (I/T): `app/web.py` serves HTTP on port 8550 with no TLS and no explicit host, so it relies on Flet's default bind; if reachable from the LAN, credentials and tokens travel in clear | 2 | 4 | 8 Medium | Avoid | Run local-only (policy: loopback or desktop mode; TLS reverse proxy if ever shared) | **PARTIAL** `test_app_entrypoint_is_callable` (smoke only). **PROPOSED** `test_web_binds_loopback_only` | Medium |
| **R-15** | **Assurance gap from stale or unused code and docs** (T): `app/rbac.py` cannot be imported (needs `DB_NAME`, `get_connection`); `app/audit.py` uses table `audit_logs`; `app/crypto.py` rules differ from the live path; `data/schema.sql` does not match `db.init_db()`; two tests exercise `crypto.py` rather than live code; `security_design.md` lists Caretaker `tenants:update` and Accountant `tenants:contact_unmasked`, which the database does not grant | 3 | 3 | 9 Medium | Mitigate — **OPEN** | Live path is covered by other tests. Fix: delete or realign the legacy modules, repoint tests, correct the design doc and schema file | **PARTIAL** (live behaviour verified elsewhere). **PROPOSED** `test_all_app_modules_import` and a doc-vs-DB permission check | Medium |
| **R-16** | **Cascade deletion** (D/T): `DELETE FROM tenants` also removes that tenant's payments and maintenance requests (restore test step 2: tenants 2→0, payments 1→0, requests 1→0) | 3 | 4 | 12 High | Mitigate — **OPEN** | Only the Owner has `tenants:delete`; `TENANT_DELETE` audited; recoverable from backup (RPO 24 h). Fix: soft-delete or block deletion while records exist | **EXISTS** `restore_test.py` step 2 (demonstrates the impact). **PROPOSED** `test_tenant_with_payments_cannot_be_hard_deleted` | Medium |

### Risk summary

| Band | Count | Risk IDs |
| :--- | :-: | :--- |
| Critical (20–25) | 1 | R-02 |
| High (10–16) | 12 | R-01, R-03, R-04, R-05, R-06, R-07, R-08, R-09, R-10, R-11, R-12, R-16 |
| Medium (5–9) | 3 | R-13, R-14, R-15 |
| Low (1–4) | 0 | — |

**Fix order** (highest residual risk first): **R-02** → **R-10** → **R-13** → **R-06 / R-08** → **R-16** → **R-15**. Each is a small code or configuration change; none needs a redesign.

---

## 6. Traceability and re-verification

### 6.1 Commands (run from the project root, Windows venv)

```powershell
.venv\Scripts\python.exe -m pytest -v                 # expect: 29 passed
.venv\Scripts\python.exe -m bandit -r app/ -ll         # expect: 0 Medium / 0 High
.venv\Scripts\python.exe -m pip_audit                  # expect: No known vulnerabilities found
.venv\Scripts\python.exe restore_test.py               # expect: RESULT: 8/8 checks passed
git ls-files .env data/*.db data/backups               # expect: no output (secrets and data not tracked)
```

### 6.2 Observations reproduced on December 9, 2026 (on a temporary copy of the project DB)

| # | Observation | Risk |
| :-: | :--- | :--- |
| 1 | `auth.hash_password` accepted `aaaaaaaaaaaa`, `password1234`, `111111111111` | R-02 |
| 2 | The only Owner changed their own role to Caretaker; Owners remaining: 0 | R-13 |
| 3 | After deleting the last 2 audit rows, `verify_audit_chain` returned "verified intact" | R-06 |
| 4 | 5 failed logins on `owner_admin` made the correct password fail too | R-09 |
| 5 | `restore_backup()` accepted a non-database file; the DB then failed with "file is not a database" until restored again | R-10 |
| 6 | `DELETE FROM tenants` removed the related payments and maintenance requests | R-16 |

### 6.3 Proposed tests (not yet written)

| Test | Should assert | Risk |
| :--- | :--- | :-: |
| `test_weak_password_rejected` | `auth.hash_password("aaaaaaaaaaaa")` and `"password1234"` raise `ValueError` | R-02 |
| `test_cannot_demote_last_owner` | `admin_change_user_role` on the last Owner raises and the Owner count stays ≥ 1 | R-13 |
| `test_audit_tail_truncation_detected` | Verification compares against a stored last-hash/count and fails when newest rows are removed | R-06 |
| `test_restore_rejects_invalid_backup` | Restoring a non-SQLite file, or a path outside `BACKUP_DIR`, raises and leaves the live DB unchanged | R-10 |
| `test_startup_fails_without_secrets` | Importing the app with a missing or short key raises `RuntimeError` | R-08 |
| `test_approved_payment_cannot_be_deleted` | `delete_payment` on an Approved payment is refused | R-05 |
| `test_tenant_with_payments_cannot_be_hard_deleted` | `delete_tenant` is refused (or soft-deletes) when payments exist | R-16 |
| `test_web_binds_loopback_only` | Web entrypoint is configured for `127.0.0.1` | R-14 |
| `test_all_app_modules_import` | Every module in `app/` imports without error | R-15 |

---

## 7. Review

This model is reviewed (a) after any change to roles, schema, authentication or backup code, (b) after every security incident, and (c) at least once a year. Update the register first, then the controls.
