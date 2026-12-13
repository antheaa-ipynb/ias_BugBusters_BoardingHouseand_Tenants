# Team Contribution & AI Tool Disclosure Statement (Section 15)

**Course:** CS 319 — Information Assurance and Security  
**Project:** Bug Busters — Boarding House & Tenant Access Portal (Scenario 9, Track A)  
**Repository:** `antheaa-ipynb/ias_BugBusters_BoardingHouseand_Tenants`  
**Team Members:**
* **Catangui, Lai Pauline**
* **Hernandez, Antoinitte**
* **Pacer, Thea Ann**

---

## 1. Individual Contributions & Ownership Matrix

Ownership and engineering responsibilities below are traced directly to the milestone entries in [`docs/dev_log.md`](dev_log.md):

| Team Member | GitHub Handle | Primary Modules & Deliverables Owned | Milestone & Development Log Contributions |
| :--- | :--- | :--- | :--- |
| **Catangui, Lai Pauline** | `@lacatangui-max` | `app/db.py` (schema), `app/crypto.py` (`get_required_secrets()`), `app/services.py` (SoD & IDOR controls), `app/auth.py` (`verify_session()` active-user revocation), `docs/` | **M1 (Nov 23, 2026):** Normalized the SQLite schema (`users`, `roles`, `permissions`, `role_permissions`, `tenants`, `payments`, `maintenance_requests`, `audit_log`) and enforced fail-closed `RuntimeError` validation in `get_required_secrets()`.<br>**M2 (Dec 2, 2026):** Implemented Separation of Duties (`recorded_by == actor["user_id"]` -> `DENY_SOD`) in `approve_payment()` and tenant ownership checks (`DENY_IDOR`) in `view_single_tenant_balance()`.<br>**M4 (Dec 9, 2026):** Executed full regression (`29 passed in 31.26s`), `bandit -r app/ -ll` (`0` Medium/High issues across 1,317 LOC), `pip-audit` (`No known vulnerabilities found`), and verified immediate session revocation for inactive users (`active == 0`) in `verify_session()`. |
| **Hernandez, Antoinitte** | `@antheaa-ipynb` | `app/auth.py` (hashing, JWT, password policy, dummy hash), `app/crypto.py` (Fernet PII encryption), `app/services.py` (contact masking), `app/web.py`, `tests/` (8-module test suite) | **M1 (Nov 26, 2026):** Implemented `hash_password()`, `verify_password()`, and `login_user()` using 12-round `bcrypt` and `HS256` JWT (30-minute expiry), added 12–72 byte password validation in `validate_password_policy()`, and implemented constant-time `DUMMY_HASH` verification.<br>**M3 (Dec 4, 2026):** Built Fernet encryption for `tenants.contact_enc` in `create_tenant()` and role-based contact masking (`***-***-XXXX` unless `tenants:contact_unmasked`) in `list_tenants()`.<br>**M4 (Dec 7, 2026):** Expanded `pytest` coverage across 8 test modules (`test_auth.py`, `test_authz_matrix.py`, `test_rbac_rules.py`, `test_audit.py`, `test_crypto.py`, `test_pentest.py`, `test_backup.py`, `test_web.py`), fixed role canonicalization (`"Caretaker"`), and upgraded `oauthlib` and `pip` to clear `pip-audit` advisories. |
| **Pacer, Thea Ann** | `@9teah1` | `app/rbac.py`, `app/services.py` (`@require_perm`), `app/db.py` (`record_audit_event()`, `verify_audit_chain()`, `create_backup()`, `restore_backup()`), `security/`, `docs/threat_model_and_risks.md`, `docs/test_and_pentest_report.md`, `docs/dev_log.md`, `.gitignore` | **M2 (Nov 30, 2026):** Built the 5-role RBAC matrix (`Owner`, `Caretaker`, `Accountant`, `Auditor`, `Tenant`) in `app/rbac.py` and server-side `@require_perm` enforcement with `DENY_PERM` logging in `app/services.py`.<br>**M3 (Dec 5, 2026):** Implemented sequential `HMAC-SHA256` audit chaining (`record_audit_event()`, `verify_audit_chain()`, `_compute_chain_digest()`) and Owner-only backup/restore (`create_backup()`, `restore_backup()`).<br>**M4 (Dec 9, 2026):** Authored `docs/threat_model_and_risks.md`, `docs/test_and_pentest_report.md`, and `docs/dev_log.md`, standardized Mermaid diagrams, and audited `.gitignore` to ensure `.env`, `*.db`, `backups/`, and `.pytest_cache/` stay excluded from version control. |

---

## 2. Git Commit & Pull Request Evidence

*Note: Theres an issue at first repository so w

| Date | Branch / PR | Commit Hash | Author | Commit / Merge Summary | Key Files |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Dec 11, 2026 | `main` | `d2f6de5` | `@antheaa-ipynb` | `Initial commit` | Repository scaffolding |
| Dec 11, 2026 | `main` | `d4386aa` | `@antheaa-ipynb` | `ADD crypto, web, and auth modules` | `app/crypto.py`, `app/web.py`, `app/auth.py`, `.gitignore` |
| Dec 12, 2026 | `member3-tests` | `6970959` | `@9teah1` | `Add authorization tests` | `security/`, `tests/` |
| Dec 12, 2026 | PR `#1` -> `main` | `ad2c72b` | `@9teah1` | `Merge pull request #1 from antheaa-ipynb/member3-tests` | `security/`, `tests/` |
| Dec 13, 2026 | `feat/ias-portal-updates` | `14cff0f` | `@antheaa-ipynb` | `feat:updates` | `app/audit.py`, `app/auth.py`, `app/db.py`, `app/main.py`, `app/rbac.py`, `app/services.py` |
| Dec 13, 2026 | PR `#2` -> `main` | `b74d1ca` | `@lacatangui-max` | `Merge pull request #2 from antheaa-ipynb/feat/ias-portal-updates` | `app/` security & RBAC modules |
| Dec 13, 2026 | `docs/security-documentation` (PR `#3`) | *(Pending merge)* | `@antheaa-ipynb` / `@lacatangui-max` | `docs: add security design, threat model, dev log, and compliance reports` | `docs/` (8 Markdown reports) |


---

## 3. AI Tool Usage Disclosure 

In accordance with CS 319 academic integrity and transparency guidelines, the team discloses all uses of generative AI tools during the development of this project:

* **AI Tools Used:** Google Gemini (web assistant)
* **Scope & Purpose of Use:**

  1. **Documentation Formatting:** Helped to format Markdown and assist how to do it