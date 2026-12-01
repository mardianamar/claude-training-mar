# MedCare CRM — PCI DSS / PII Audit Notes (Documentation Only)

> **Status:** Documentation only. No code was changed as part of this review.
> **Date:** 2026-12-01
> **Scope:** `includes/helpers.php`, `classes/PatientManager.php`, `classes/BillingManager.php`, `logs/app.log`
> **Supporting evidence checked (read-only):** `config/db.php`, `config/config.php`, `git ls-files logs`
>
> All sensitive values quoted from logs below are **redacted** in line with CLAUDE.md rule 2.

---

## 1. Where sensitive data gets written: summary

| # | Sink | Location | Data exposed | Severity |
|---|------|----------|--------------|----------|
| S1 | Log file (`logs/app.log`) | `includes/helpers.php:88-92` | Anything passed in `$context`, unredacted | **Critical** (root cause) |
| S2 | Log file | `classes/PatientManager.php:105` | Full patient payload: national_id, address, phone, email, DOB, MRN, insurance policy no. | **Critical** |
| S3 | Log file | `classes/BillingManager.php:89-94` | Raw card input (`card_input`) | **Critical** (PCI DSS) |
| S4 | PHP error log (`error_log`) | `config/db.php:41`, triggered from all three classes | Full SQL text on failure, including PII values from INSERTs | **High** |
| S5 | Database (`patients` table) | `classes/PatientManager.php:84, 98-100` | national_id, address, insurance_policy_no stored in plaintext | **High** |
| S6 | Database / storage (encrypted notes) | `includes/helpers.php:74-81` | Clinical notes stored base64-encoded, which is not encryption | **High** |
| S7 | Git repository | `logs/app.log`, `logs/php_errors.log` (tracked) | Everything in S1–S4 ends up in version control | **Critical** |
| S8 | In-memory object property | `classes/PatientManager.php:52` | SQL containing the search keyword (name/MRN) | Low (Hypothesis) |

---

## 2. Confirmed findings

### `includes/helpers.php`

- **🔴 `helpers.php:88-92` — `log_crm_event()` is an unredacted logging sink (S1).**
  `json_encode($context)` at line 90 serialises the whole context array and line 91 appends it to `LOG_FILE`. Nothing masks or allow-lists fields, so every caller that passes PII or card data writes it straight to disk. The `@` on line 91 also hides write failures.
  `LOG_FILE` resolves to `logs/app.log` (`config/config.php:21`).

- **🔴 `helpers.php:80` — the "encryption" fallback is plain base64 (S6).**
  When `mcrypt_encrypt` doesn't exist, the function returns `base64_encode($plaintext)`. mcrypt was removed in PHP 7.2, so **on PHP 8.3 this fallback runs every time**, and clinical notes get stored as reversible plaintext.

- **🟠 `helpers.php:76-77` — the crypto design is weak even when mcrypt exists.**
  The IV is static and derived from the key (`substr(md5(KEY),0,16)`). The key is hard-coded in source: `LEGACY_CRYPTO_KEY` at `config/config.php:22`. There is also no authentication tag (CBC mode with no MAC).

### `classes/PatientManager.php`

- **🔴 `PatientManager.php:105` — logs the full raw request payload (S2).**
  `'payload' => $data` writes everything the caller submitted: `national_id`, `address`, `dob`, `phone`, `email`, `insurance_policy_no`, `mrn`, and names.
  **Evidence:** `logs/app.log:3` contains a real-format national ID, full name, phone and MRN (redacted here).

- **🟠 `PatientManager.php:84, 89, 98-100` — sensitive identifiers stored in plaintext (S5).**
  `national_id` and `insurance_policy_no` go into `patients` with no encryption, tokenisation or hashing.

- **🟠 `PatientManager.php:98-102` + `config/db.php:41` — a failed INSERT dumps PII to the error log (S4).**
  `db_query()` calls `error_log('[DB ERROR] ' . ... . ' | SQL: ' . $sql)`. If the patient INSERT fails, the complete SQL goes to the PHP error log, national_id and address included.
  **Evidence of the pattern:** `logs/app.log:5` shows a full SQL statement logged after a deadlock.

- **🟠 `PatientManager.php:38` — cross-tenant data disclosure (related, not a write).**
  The `OR` conditions have no parentheses, so a keyword search returns patients from other tenants. That leaked PII can then flow into logs, exports or screenshots.
  **Evidence:** `logs/app.log:4` records a tenant_id=2 row leaking into a tenant_id=1 search.

### `classes/BillingManager.php`

- **🔴 `BillingManager.php:89-94` — raw card input written to the log (S3).**
  `'card_input' => $card_number` is logged exactly as received. This violates PCI DSS Req. 3 (do not store PAN/SAD unprotected) and Req. 10 (logs must not contain cardholder data).
  **Evidence:** `logs/app.log:1` contains a card-format value (`[REDACTED-CARD]`).

- **🟠 `BillingManager.php:56` — the method accepts a card number at all.**
  `recordPayment()` has a `$card_number` parameter but never uses it for business logic, only for logging. PAN should never reach this layer; a gateway token or last-4 should be passed instead.

- **🟡 `BillingManager.php:84-86` + `config/db.php:41` — a failed UPDATE logs full SQL (S4).**
  This one contains only amounts and IDs, so it's lower sensitivity, but it uses the same unfiltered `error_log` path (`logs/app.log:5`).

- **🟡 `BillingManager.php:72-73`.** The `payments` INSERT does **not** store the card number. This is the correct behaviour and should be kept.

### `logs/app.log`

| Line | What it contains (redacted) | Category |
|------|-----------------------------|----------|
| `app.log:1` | `card_input: [REDACTED-CARD]` (BIN + last-4 visible) | PCI DSS cardholder data |
| `app.log:2` | `card_input: ""`, amount, method | Low. Shows the field is always emitted |
| `app.log:3` | `national_id: [REDACTED]`, `first_name/last_name: [REDACTED]`, `phone: [REDACTED]`, `mrn: [REDACTED]` | PII / PHI |
| `app.log:4` | Search keyword (a patient surname) plus a cross-tenant leak notice | PII + incident evidence |
| `app.log:5` | Full SQL statement from a DB error | Data in error logs |

### Repository hygiene

- **🔴 `logs/app.log` and `logs/php_errors.log` are tracked in git (S7).** (`git ls-files logs` returns both.)
  `training/.gitignore` only excludes `.env`. Any PII or card data in those logs is now in commit history (`9138255 init`). Deleting the files in a new commit does **not** remove the data from history.

---

## 3. Hypotheses (need verification)

- **H1 — `PatientManager.php:52`:** `$this->last_query` keeps SQL containing the search keyword. This is a risk only if the object is ever `var_dump`ed, serialised or logged. No such call was found in the reviewed files.
- **H2 — `app.log:4`:** The code that writes the "Search query returned 2 rows" WARN line is not in the reviewed files. That caller may log search keywords (names, MRNs) routinely.
- **H3 — `logs/` web exposure:** It is unknown whether `logs/` is reachable over HTTP in the Docker/Apache setup. If it is, the log files can be downloaded publicly.
- **H4 — `logs/php_errors.log`:** This file was not reviewed. It probably contains `[DB ERROR]` lines with full SQL (see S4).

## 4. Missing requirements

- No documented **data classification** saying which fields count as PII, PHI or PCI.
- No **log retention / rotation / access-control** policy.
- No defined **redaction allow-list** for logging (which fields may be logged and in what form).
- No **key management** requirement (where keys live, rotation) for encrypting notes and national IDs.

---

## 5. Three rules the team must follow before sharing logs or fixtures

### Rule 1 — Redact before it leaves your machine
Never share a log, fixture, SQL dump, screenshot or test output until it has been scrubbed of:
- card numbers: full PAN; keep at most the last 4 digits as `****4242`
- `national_id`
- full names, phone, email, address, DOB
- MRN and insurance policy numbers
- clinical notes

This applies to tickets, chat, PRs, and **AI prompts**. Use `[REDACTED-<FIELD>]` placeholders. If you're unsure whether something is sensitive, treat it as sensitive.

### Rule 2 — Fixtures must be synthetic, never copied from real or production data
Test fixtures and seed data must use obviously fake values:
- documented test PANs, e.g. `4111111111111111`, used **only** in fixtures and never in logs
- fake national IDs such as `TEST-ID-0001`
- `example.com` emails
- `+65-0000-xxxx` phone numbers

Nobody may build fixtures by exporting rows from a live or shared database, `logs/app.log`, or a customer's environment.

### Rule 3 — Logs and secrets never go into version control or shared channels
- `logs/`, `*.log`, `.env`, and database dumps must be in `.gitignore`. Check with `git ls-files` before every push.
- If sensitive data is ever committed:
  1. Treat it as a security incident and report it.
  2. Purge it from history (e.g. `git filter-repo`); a follow-up delete commit is not enough.
  3. Rotate any exposed keys, such as `LEGACY_CRYPTO_KEY`.
- To share log evidence, send only the specific redacted lines, never the whole file.

---

## 6. Suggested remediation order (for later tickets; not done here)

1. Add a redaction allow-list inside `log_crm_event()` (`helpers.php:88`). This fixes S1–S3 at the source.
2. Remove `$card_number` from `recordPayment()` (`BillingManager.php:56, 93`) and replace `'payload' => $data` with `patient_id` only (`PatientManager.php:105`).
3. Stop logging raw SQL in `db_query()` (`config/db.php:41`). Log the error code and query name instead.
4. Untrack `logs/`, update `.gitignore`, and purge history (S7).
5. Replace `encrypt_note_legacy()` with `sodium_crypto_secretbox` or `openssl_encrypt` AES-256-GCM with a random IV, and move the key out of source (S6).
6. Encrypt or tokenise `national_id` at rest (S5) and fix the tenant-isolation parentheses (`PatientManager.php:38`).
