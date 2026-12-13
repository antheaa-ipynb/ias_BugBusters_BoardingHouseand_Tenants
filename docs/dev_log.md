# Development Log — Bug Busters Boarding House & Tenants

**Team Members:** Catangui, Lai Pauline | Hernandez, Antoinitte | Pacer, Thea Ann  

---

## Milestone 1 (M1): Architecture, Schema & Cryptographic Foundation

### Entry 1 — November 23, 2026 (written by: Catangui, Lai Pauline)
* **Built:** Defined the SQLite schema (`app/db.py`) including normalization of tables for `users`, `roles`, `permissions`, `role_permissions`, `tenants`, `payments`, `maintenance_requests`, `audit_log`, and `get_required_secrets()` in `app/crypto.py`.
* **Problem:** In the first bootup process without setting up `.env`, the program starts with fallback blank strings, potentially leading to token and encrypted contact signing with default fallbacks.
* **Fix:** Enhanced `app/crypto.py` such that `RuntimeError` is raised on startup whenever `IAS_JWT_SECRET`, `IAS_HMAC_KEY`, and `IAS_FERNET_KEY` are missing or have a shorter length than entropy.
* **Security decision:** Fail-closed secret loading avoids insecure bootup process and stores keys securely not in version control.
* **Learned & Next:** Never have silent fallback keys in secure modules. Next: hashing and JWT authentication in `app/auth.py`.

### Entry 2 — November 26, 2026 (authored by: Hernandez, Antoinitte)
* **Implemented:** Created `hash_password()`, `verify_password()`, and `login_user()` methods in `app/auth.py` using `bcrypt` library (`rounds=12`) and `PyJWT` library (`HS256`, 30-minute expiry).
* **Problem:** Password authentication with long passphrases resulted in `ValueError: password cannot be longer than 72 bytes` raised by `bcrypt`, whereas password authentication with non-existent usernames was faster than that for valid usernames.
* **Fix:** Created explicit validation in `validate_password_policy()` to check length of 12 to 72 bytes, added `DUMMY_HASH` verification in `authenticate_user()` to run `bcrypt.checkpw()` in case of non-existent usernames.
* **Security Decision:** Enforcing the length up to 72 bytes ensures the absence of password truncation in case of `bcrypt`, the constant-time dummy verification process prevents timing attacks when verifying usernames.
* **Learned & Next Steps:** Authentication error messages should have matching text and execution time. Next: create user lock-out after repeated failed attempts.
---

## Milestone 2 (M2): RBAC, Ownership (IDOR) & Separation of Duties

### Entry 3 — November 30, 2026 (written by: Pacer, Thea Ann)
* **Built:** Built the 5-role RBAC matrix (`Owner`, `Caretaker`, `Accountant`, `Auditor`, `Tenant`) in `app/rbac.py` and the main `@require_perm` decorator in `app/services.py`.
* **Problem:** While doing integration tests, it became clear that a `Caretaker` user familiar with the service function name could directly call `approve_payment()` when the UI button was hidden.
* **Solution:** Required the decorator `@require_perm("payments:approve")` on the service function `approve_payment()` in `app/services.py` and logged all denied permissions as `DENY_PERM`.
* **Security decision:** UI visibility will never be a security boundary; all privileged operations need to have deny-by-default authorization at the server side.
* **Learned & Next:** Putting permission requirements in one place via decorators avoids accidental holes in authorization across different services endpoints. Next: data ownership and SoD.

### Entry 4 — December 2, 2026 (written by: Catangui, Lai Pauline)
* **Built:** Added separation of duties to `view_single_tenant_balance()` and `approve_payment()` (in `app/services.py`).
* **Problem:** While trying out the rent process flows, `acct_staff` could enter a rent payment (`record_payment`) and then directly approve that payment (`approve_payment`), which created a potential for fraud by a single individual.
* **Fix:** Introduced Separation of Duties control check (`if payment["recorded_by"] == actor["user_id"]: raise PermissionDenied(...)`) with `DENY_SOD` log as well as ownership check (`tenant["user_id"] == actor["user_id"]`) with `DENY_IDOR` log.
* **Security decision:** By having separate processes for recording a payment and approving it, we ensure that one single compromised or rogue accounting account cannot create fake rent payment receipts.
* **Learned & Next:** Permissions are not enough for security in cases where business logic depends on record ownership or transaction history. Next: encrypt personal information of the boarders at rest and create audit trail.

---

## Milestone 3 (M3): Field Encryption, Hash-Chained Audit Log & Backup Recovery

### Entry 5 — December 4, 2026 (authored by: Hernandez, Antoinitte)
* **Features Completed:** Created Fernet encryption for `tenants.contact_enc` and phone masking based on role using `list_tenants()` (`app/services.py`).
* **Issue Encountered:** Caretaker and Auditor views decrypted the phone number before masking it and queries on SQLite showed plain contacts before migration.
* **Fix:** Modified `create_tenant()` to save only ciphertext in `contact_enc` and allowed unmasking to callers with `tenants:contact_unmasked` (`Owner` role only). All other roles received `***-***-XXXX`.
* **Security Considerations:** Boarders' contact numbers are encrypted when stored and thus protected from PII leakage if the file `data/boarding_house_ias.db` gets copied. Masking decreases chances of exposing it to other users while performing regular tasks.
* **Learning Points & Next Steps:** Sensitive PII should be encrypted in storage and also masked whenever accessed through read queries. Next: add HMAC-SHA256 chain to `audit_log`.

### Entry 6 — December 5, 2026 (author: Pacer, Thea Ann)
* **Implemented:** HMAC-SHA256 chaining of hashes in sequence (`record_audit_event()` and `verify_audit_chain()` in `app/db.py`) and Owner-only SQLite database backup/restore (`create_backup()`, `restore_backup()`).
* **The Problem:** Modification of individual row's `outcome` column directly on SQLite database was not detected since rows were only time-stamped without any crypto-linking.
* **Solution:** Inclusion of `prev_hash`, `timestamp`, `actor_user_id`, `action`, `target` and `outcome` in `_compute_chain_digest()` using `IAS_HMAC_KEY`, such that modification/deletion of any previous row invalidates every other `entry_hash` in sequence.
* **Security decision:** HMAC-SHA256 chaining with key makes it impossible for an attacker with database write permissions to forge a valid audit hash without knowing `.env` secrets.
* **Take-away:** Logs should be tamper-proof, not just append-only logs in UI code. Next: Automated security suite tests, `bandit` and `pip-audit`.

---

## Milestone 4 (M4): Security Testing, Dependency Hardening & Peer Penetration Review

### Entry 7 — December 7, 2026 (written by: Hernandez, Antoinitte)
* **Built:** Extended the `pytest` test cases into 8 test modules (`test_auth.py`, `test_authz_matrix.py`, `test_rbac_rules.py`, `test_audit.py`, `test_crypto.py`, `test_pentest.py`, `test_backup.py`, `test_web.py`) and ran `bandit` and `pip-audit`.
* **Problem:** `test_admin_reauth_required_for_user_management` was failing with `ValueError: Invalid role selected.` at `app/services.py:271`. Also, `pip-audit` detected advisories for `oauthlib` and `pip`.
* **Fix:** Found that the `ValueError` is caused because `ROLE_PERMISSIONS` in `app/rbac.py` expects `"Caretaker"` (capital `C`) and not a user name string and corrected the test assertion, then upgraded `oauthlib` and `pip` in `.venv`.
* **Security decision:** Strict canonicalization of roles prevents silent privilege elevation bugs, and dependency on packages without CVEs ensures supply chain security.
* **Learned & Next:** Negative tests automated the detection of mismatches between seeding and validation logic of the service. Next: Confirm the other 29 tests and final reports.

### Entry 8 — December 9, 2026 (by: Catangui, Lai Pauline)
* **Built:** Regression tests (`29 passed in 31.26s`), `bandit -r app/ -ll` (`0` Medium/High severity issues out of 1,317 LOC), `pip-audit` (`No known vulnerabilities found`), and completed all security documentation (`docs/`).
* **Problem:** Inactive session tokens created before user deactivation could still be used if `verify_session()` only verified the JWT signature and expiration.
* **Solution:** Verified `verify_session()` in `app/auth.py` queries `SELECT active FROM users` on each call and instantly rejects inactive users (`active == 0`) by `test_deactivated_user_loses_access`.
* **Security design:** Using a stateless JWT signature along with an active flag lookup ensures instant revocation when staff accounts are disabled.
* **Learnings & Next Steps:** Defense in depth necessitates validation of authentication, authorization, encryption, and auditability before deploying. Project ready for demo and submission.

### Entry 9 — December 9, 2026 (written by: Pacer, Thea Ann)
* **Completed:** Documentations for (`docs/threat_model_and_risks.md`, `docs/test_and_pentest_report.md`, `docs/dev_log.md`) and security audit of all the files in the repository and their `.gitignore` policies.
* **Problem:** While reviewing our work, we realized that there is a possibility of including the raw database snapshots (`backups/*.db`), SQLite database (`data/boarding_house_ias.db`), or `.env` file in the commits, and the Mermaid syntax should be cleaned up.
* **Solution:** We confirmed that the `.gitignore` ignores all the required files such as `.env`, `*.db`, `backups/`, and `.pytest_cache/`. Furthermore, the Mermaid flowchart syntax has been made standard, and the risks identified have been verified to have a corresponding passing `pytest` case.
* **Security decision:** Maintaining the secrets and the live or backup databases outside the version control will ensure that the secrets are not pushed in the common repository, and no credentials or boarder’s personal details are leaked.
* **Learning & Next:** Final security touches include verification of code and repository practices together. Next Step: Final `git status` check and submission of the project package.