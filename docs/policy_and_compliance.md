# Information Security Policy and Data Privacy Compliance

**Organization:** Bug Busters Boarding House Management, Nabua, Philippines
**System:** Bug Busters Boarding House & Tenants — Secure Access Control Portal
**Version:** 1.0 — December 9, 2026 | **Review:** yearly, and after any incident or major change
**Policy owner:** Owner (management) | **Data Protection Officer (DPO): Lai Pauline Catangui** 
**Related documents:** `threat_model_and_risks.md` (risk IDs "R-xx"), `bia_and_recovery.md`, `security_design.md`

## 1. Purpose, scope and responsibilities

This policy protects the personal data of tenants and the financial records of the boarding house. It applies to everyone who uses the system (staff and tenants), to the host computer, and to every copy of the database, including backups.

| Role | Responsibility under this policy |
| :--- | :--- |
| **Owner** | Approves policy; manages accounts; performs backups and restores; leads incident response; acts as DPO unless another person is named |
| **Caretaker / Accountant** | Use only the functions of their role; report suspected incidents immediately |
| **Auditor** | Independent checks: audit-chain verification, quarterly access review |
| **Tenant** | Keeps own password secret; reports suspicious activity on their account |

---

## 2. Access control

1. **Least privilege.** Access is granted only through the five roles. Permissions are stored in database tables, not in code, and only the Owner can change them.

   | Role | May | May not |
   | :--- | :--- | :--- |
   | Owner | Everything: users, tenants, payments, maintenance, backup/restore, audit log | — |
   | Caretaker | View tenants (contact masked); view and update maintenance | Touch payments, users, backups |
   | Accountant | View tenants (contact masked); record, edit and approve payments | Approve a payment they recorded; manage users |
   | Auditor | Read tenants (masked), payments, maintenance and the audit log | Change any data |
   | Tenant | See own record, balance, payments and maintenance; file maintenance requests | See any other tenant |

2. **Deny by default.** Every service function checks permission on the server side. Hiding a button is never an access control.
3. **Ownership and separation of duties.** A tenant can only read their own data. The person who records a payment can never approve it.
4. **Accounts.** One account per person; no shared accounts. Create an account only on the Owner's instruction. When someone leaves or changes job, the Owner deactivates or re-roles the account **the same day**; deactivation blocks the next action immediately.
5. **Administrative changes** (create user, change role, reset password, activate/deactivate) require the Owner to re-enter their own password.
6. **Keep an Owner.** At least one active Owner account must always exist. An Owner never changes their own role. A second, sealed Owner account is kept as a break-glass option (see R-13).
7. **Access review.** The Auditor reviews all users and roles every quarter and reports leftovers to the Owner.
8. **Physical and host.** The host computer is in a locked room or locked when unattended, uses a screen lock, and the `data/` folder and `.env` are readable only by the OS account that runs the app.
9. **Local use only.** Run the app in desktop mode or on the local machine. Do not expose the web mode (plain HTTP, port 8550) to the network (R-14).

---

## 3. Password and authentication

| Requirement | Detail | Status |
| :--- | :--- | :---: |
| Length | At least 12 characters, at most 72 bytes (bcrypt limit) | Enforced |
| Quality | Not on a common-password list; must mix letters and digits; no repeated single character | **Gap — R-02** |
| Uniqueness | Unique per person; never shared or written down in plain view | Procedure |
| Default credentials | Demo and seeded passwords **must** be replaced before real use | **Gap — R-02** |
| Storage | Salted bcrypt, cost 12; hashes are never displayed or logged | Enforced |
| Failed logins | Same message for unknown user and wrong password; lock the account 15 minutes after 5 failures | Enforced |
| Sessions | Signed token, 30-minute lifetime, identity only (roles are looked up live); log out when leaving the screen | Enforced |
| Multi-factor | Not implemented. Accepted limitation, compensated by lockout, short sessions and local-only use | Accepted |
| Secrets | `IAS_JWT_SECRET`, `IAS_FERNET_KEY`, `IAS_HMAC_KEY` live only in `.env` or the environment; never in code, chat, email or Git; the app refuses to start without them | Enforced |
| Key rotation | The JWT secret may be rotated at any time (it signs everyone out). **Do not** replace the Fernet or HMAC key without a migration, or contact numbers become unreadable and the audit chain unverifiable | Procedure |

Change a password immediately if compromise is suspected; the Owner can reset any password.

---

## 4. Data classification and handling

| Class | Examples in this system | Storage and display | Sharing | Retention and disposal |
| :--- | :--- | :--- | :--- | :--- |
| **Restricted** | Contact numbers (`contact_enc`), password hashes, audit log, secrets in `.env`, session tokens | Contact numbers encrypted (Fernet) at rest and masked (`***-***-1234`) except for the Owner and the tenant themselves; hashes and secrets never displayed | Never by email, chat or screenshot | Contact number removed at the end of the retention period; secrets rotated per section 3 |
| **Confidential** | Tenant name, room, balance, rent payments | Database with role-based access; shown only to roles that need it | Only to the tenant concerned, Owner, Accountant, Auditor; to outside parties only with a legal basis confirmed by the DPO | Kept for the tenancy plus `[X years — Owner to confirm with the accountant]`, then deleted |
| **Internal** | Maintenance requests, usernames, role definitions | Database with role-based access | Staff only | Kept while operationally useful |

* **Backups carry the highest class of what they contain** (Restricted). Encrypt any copy that leaves the host and keep it in a locked place.
* **No personal data** on personal phones, USB sticks without encryption, or printed lists left unattended. Shred printouts.
* **Collect only what is needed:** name, room, contact number, balance. No ID photos, government ID numbers or biometrics.
* **Classification note.** Under RA 10173 §3, as we read it, names and contact numbers are *personal information*; "sensitive personal information" is a defined list (for example age, health, government-issued ID numbers). We label contact numbers Restricted by internal choice because they enable harassment and identity fraud, and we treat any incident touching them as potentially notifiable (section 7).

---

## 5. Logging and monitoring

* **Logged:** every login (success and failure), every permission denial (`DENY`, `DENY_IDOR`, `DENY_SOD`), every create/update/delete of tenants, payments, maintenance and users, role changes, password resets, failed re-authentication, backups and restores. Each entry has actor, action, target, outcome and a UTC timestamp.
* **Never logged:** passwords, tokens, keys, or plaintext contact numbers.
* **Protection:** entries are chained with HMAC-SHA256, so edits to a row are detected. Only the Owner and Auditor can read the log. Keep the host clock correct.
* **Retention:** at least 12 months `<!-- TODO(team): confirm -->`.

| Frequency | Who | Check |
| :--- | :--- | :--- |
| Weekly | Auditor | Run **Verify audit chain**; scan for 5+ failed logins on one account, any `DENY_*`, off-hours admin actions, `ROLE_CHANGE`, `PASSWORD_RESET`, `USER_STATUS` |
| After every restore or incident | Auditor | Verify the chain immediately |
| Monthly | Owner | Export the audit log and record the **last entry hash and row count** somewhere off the host (this catches deleted newest rows — R-06) |
| Quarterly | Auditor | Access review (section 2.7) |

**Alert rules:** any `DENY_SOD` or `DENY_IDOR` is investigated within 1 business day; 5+ failed logins on one account are reported to the Owner the same day; a **chain-verification failure is a P1 incident**.

---

## 6. Incident response

**Roles:** *Incident Commander* = Owner. *DPO* = as named above. *Technical lead* = a team member or IT contact `<!-- TODO(team): name -->`. *Auditor* = independent verifier. *Everyone* = reports within 1 hour of noticing anything odd.

| Severity | Examples | Response |
| :--- | :--- | :--- |
| **P1** | Possible exposure of personal data; audit-chain failure; Owner account compromised; ransomware or DB tampering | Start immediately; the 72-hour breach clock may be running (section 7) |
| **P2** | Repeated login attacks; one compromised account with no sign of data access | Same day |
| **P3** | Policy violations, weak or shared password found | Within 1 week |

**Procedure**

1. **Report** to the Owner at once (≤ 1 hour). Write down the exact time of discovery.
2. **Contain:** deactivate affected accounts; stop the app or disconnect the host; rotate `IAS_JWT_SECRET` to sign everyone out.
3. **Preserve evidence before cleaning up:** copy the DB and backups, record their SHA-256, export the audit log.
4. **Assess:** run the audit-chain check; determine which tables and which tenants are involved, and the time window.
5. **Decide on notification** (section 7) and record the decision and reasons.
6. **Recover:** reset passwords, rotate secrets safely, restore from the last good backup if integrity is in doubt (`bia_and_recovery.md` §6).
7. **Review within 5 business days:** root cause, update the risk register and tests, record lessons learned.

| Contact | Name | Phone / email |
| :--- | :--- | :--- |
| Owner / Incident Commander | `Antoinitte Hernandez` | `anhernandez@my.cspc.edu.ph` |
| DPO | `Lai Catangui` | `lacatangui@my.cspc.edu.ph` |
| Technical lead | `<Thea Pacer` | `<thpacer@my.cspc.edu.ph` |

---

## 7. Data Privacy Act compliance map

Basis: Data Privacy Act of 2012 (RA 10173) — §11 general principles, §16 rights of the data subject, §20 security of personal information.

| DPA principle / measure | What we do | Where (code / test) | Status |
| :--- | :--- | :--- | :---: |
| **Transparency** (§11) | Tell tenants in plain language at move-in what we collect, why, who sees it, how long we keep it, and how to use their rights; tenants can see their own data in the app | Privacy notice (document); `tenants:read_own`, `payments:read_own` | Partial — notice text still to be issued |
| **Transparency** (§11) | Keep a record of who accessed or changed data | `audit_log`; `test_hmac_audit_chain_integrity_and_tamper_detection` | Implemented |
| **Legitimate purpose** (§11) | Use data only for room allocation, rent collection, maintenance and legal duties; no marketing or outside sharing without consent or legal basis | Permission matrix; the app has no export or sharing feature | Implemented; purposes written in the notice |
| **Legitimate purpose** (§11) | Only roles that need the data for those purposes can reach it | RBAC, ownership checks; `test_role_permission_matrix`, `test_tenant_ownership_blocks_idor` | Implemented |
| **Proportionality** (§11) | Collect the minimum: name, room, contact number, balance | `tenants` schema | Implemented |
| **Proportionality** (§11) | Show the minimum: contact numbers masked for staff roles | `mask_contact`, `list_tenants`; `test_role_permission_matrix` (care_staff, `tenants:contact_unmasked` = denied) | Implemented |
| **Proportionality** (§11) | Keep data no longer than necessary | Retention schedule (section 4); deletion is manual | Partial — no automatic deletion; hard delete cascades (R-16) |
| **Security — organizational** (§20) | Policy, defined roles, DPO, separation of duties, quarterly access review, incident procedure | This document; `approve_payment`; `test_separation_of_duties_on_rent_approval` | Partial — DPO and staff awareness session to be scheduled |
| **Security — physical** (§20) | Locked host, screen lock, backups stored securely | Section 2.8; `bia_and_recovery.md` §4 | Procedure — depends on premises |
| **Security — technical** (§20) | bcrypt, signed short-lived sessions, lockout, RBAC, Fernet encryption of contacts, parameterized SQL, HMAC audit chain, backups, static and dependency scans | `app/auth.py`, `services.py`, `db.py`; 29 passing tests; bandit; pip-audit | Implemented except R-02, R-06, R-07, R-10 |
| **Data-subject rights** (§16) | Tenants may ask to access, correct, block or erase their data and may object; Owner replies within `[X days — Owner to set]` | `tenants:read_own`; staff can change a room (`update_tenant_room`) | Partial — correcting a name or contact currently means re-creating the record |
| **Breach management** (§20(f); NPC Circular 16-03) | Incident procedure and 72-hour notification below | Sections 6 and 7 | Defined — rehearse with a tabletop exercise |
| **Accountability** (§21) | DPO designated; written policy; audit log | This document | Partial — DPO to be named |

### Breach response procedure — who is told, and when

**The clock.** Under NPC Circular 16-03 (Personal Data Breach Management), the Commission must be notified within **72 hours** of knowledge, or reasonable belief, that a notifiable personal data breach has occurred (§17(A)). Affected data subjects must be notified within the same 72 hours (§18(A)). The clock starts at **discovery**, not when the investigation ends. If details are still unknown, notify on the information available.

**Is it notifiable?** Section 20(f) of the Act requires notification when personal information that could enable identity fraud, or sensitive personal information, is reasonably believed to have been acquired by an unauthorized person and this is likely to cause a real risk of serious harm. **Default rule: treat every incident that may have exposed names, contact numbers or balances as notifiable until the DPO records a reasoned decision that it is not.**

| When (from discovery) | Action | Who acts | Who is told |
| :--- | :--- | :--- | :--- |
| **T + 0 to 1 h** | Report; note exact discovery time; open the breach record | Whoever finds it → Owner | **Owner / Incident Commander**, then **DPO** |
| **≤ 4 h** | Contain (section 6, step 2); preserve evidence | Technical lead, Owner | Auditor; staff on a need-to-know basis |
| **≤ 24 h** | Assess data, number of tenants, how it was obtained, likely harm; decide notify / not notify **in writing** | DPO, Auditor | Owner (decision signed) |
| **≤ 72 h** | If notifiable: submit the breach notification to the **NPC** through its breach-reporting channel *and* notify **each affected tenant** in writing | Owner / DPO | **NPC; every affected tenant** |
| **After 72 h** | Send any further report the NPC requires; finish recovery; review within 5 business days | DPO, Owner | NPC (as directed); tenants (updates) |

**Notification content:** what happened and how; which personal data were involved; what we have done to contain it and reduce harm; what the tenant should do (change passwords, watch for scam calls or texts); DPO contact details.

**Other contacts (as needed):** law enforcement (for example the NBI or PNP cybercrime units) if a crime is suspected; the bank or e-wallet provider if payments were manipulated.

**Rules to remember**
* Postponement, or notifying tenants by alternative means, is possible only with the NPC's approval (Circular 16-03 §18(B)).
* Record **every** incident in the breach register, including ones judged not notifiable, with the reasoning.
* Before relying on these citations, check the current text of the Circular and the NPC's submission channel at privacy.gov.ph.

---

## 8. Compliance, exceptions and review

* Breaking this policy may lead to account suspension and, for staff, disciplinary action.
* Exceptions need the Owner's written approval and an end date. Known open exceptions: **R-02** (password quality, default credentials), **R-13** (last-Owner protection), **R-10** (restore validation, off-disk backup), **R-06** (audit truncation), **R-14** (network exposure) — tracked in `threat_model_and_risks.md`.  
**Approved by:** Antoinitte Hernandez / Incident Commander/Owner
**Date:**  December 9, 2026
**Exception Review / End Date:** February 9, 2027
* The policy is reviewed yearly and after every P1 incident.
