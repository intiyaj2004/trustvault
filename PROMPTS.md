# TrustVault — AI Prompt & Fix Log (`PROMPTS.md`)

Tool used: Gemini. Below are five dated entries documenting where AI-generated code or suggestions had bugs or weak security defaults, and how I fixed them.

---

### Entry 1 — 2026-12-10: Silent Migration Failure on Startup
- **What I asked for:** A PostgreSQL schema migration script and Python helper (`run_migrations()`) to create the tables on Render Postgres.
- **What the AI produced:** A `run_migrations()` function that looped over `migrations/*.sql` and printed `"Migration successful!"`, plus a PowerShell one-liner with escaped quotes to verify the tables.
- **What was wrong:** My SQL file had been placed in a nested `migrations/migrations/001_init.sql` folder, and `run_migrations()` silently succeeded without running any SQL. When I tested `/signup`, the app crashed with `psycopg.errors.UndefinedTable: relation "users" does not exist`. The PowerShell verification one-liner also failed with a Python `SyntaxError` due to quote escaping on Windows.
- **What I did instead:** Checked the directory with `dir migrations`, moved `001_init.sql` into `migrations/`, removed the nested folder, and verified table creation directly by starting `uvicorn app.main:app --reload` and completing a live signup/login flow.
- **Commit:** `feat: implement server-side auth with bcrypt, DB sessions, and UI templates`

---

### Entry 2 — 2026-12-10: Render Deployment Failure (`psycopg-binary==3.2.3`)
- **What I asked for:** A `requirements.txt` for FastAPI and PostgreSQL that deploys cleanly on Render's free tier.
- **What the AI produced:** Pinned `psycopg[binary]==3.2.3`.
- **What was wrong:** Render's Python runtime had no matching wheel for `psycopg-binary==3.2.3` (only `3.2.10+` was available), causing the deploy build to fail.
- **What I did instead:** Read the Render build logs, updated `requirements.txt` to `psycopg[binary]>=3.2.10`, and pushed the fix so Render rebuilt cleanly.
- **Commit:** `fix: bump psycopg[binary] to >=3.2.10 for Render Python compatibility`

---

### Entry 3 — 2026-12-10: Authorisation & Instant Revocation (G1, G2, G3)
- **What I asked for:** Document upload, viewing, downloading, and sharing with instant revocation.
- **What the AI produced / initial pattern risk:** Standard file-upload tutorials save files to a local folder (which is wiped on Render restarts and risks exposing static URLs) or encode permissions in client-side tokens/UI buttons (which fail G2 and G3 when revoked or called directly).
- **What was wrong:** Hiding a Download button in HTML does not stop a `view`-only user from calling `/documents/<id>/download` directly, and cached responses or stateless tokens can still serve a file after revocation.
- **What I did instead:** Stored file bytes in PostgreSQL `BYTEA` with random UUIDs, centralized all server-side checks in `app/access.py` (`get_document_and_permission()` and `require_owner_or_admin()`), enforced `Cache-Control: no-store` on `/view` and `/download`, and verified G1–G4 with automated `pytest` tests.
- **Commit:** `feat: add private document upload and server-side view/download access control`

---

### Entry 4 — 2026-12-10: Tamper-Evident Append-Only Audit Trail (G5)
- **What I asked for:** An audit trail that records every security-relevant action and cannot be edited or deleted.
- **What the AI produced / initial pattern risk:** Simply omitting `UPDATE`/`DELETE` routes in FastAPI leaves the `audit_logs` table mutable at the database level, and computing a hash chain (`prev_hash` -> `entry_hash`) without locking can fork under concurrent requests.
- **What was wrong:** Without a database-level guard and transaction lock, direct edits could go undetected and concurrent writes could break the hash chain.
- **What I did instead:** Added a PostgreSQL `BEFORE UPDATE OR DELETE` trigger (`prevent_audit_log_mutation()`) in `migrations/001_init.sql`, used `pg_advisory_xact_lock` in `write_audit_log()` to serialize hash-chain inserts, added live SHA-256 chain verification on `/audit`, and wrote `test_g5_audit_trail_complete_and_append_only` to prove both the trigger and chain work.
- **Commit:** `feat: add sharing, instant revocation, owner-only delete, and hash-chained audit viewer`

---

### Entry 5 — 2026-12-10: `pytest` Import Path Error on Windows
- **What I asked for:** An automated `pytest` security suite (`tests/test_security.py`) that anyone can run with `pytest -v`.
- **What the AI produced:** `tests/test_security.py` importing `from app.db import ...` without configuring `pythonpath`.
- **What was wrong:** Running `pytest -v` from the project root failed immediately with `ModuleNotFoundError: No module named 'app'`.
- **What I did instead:** Added `pytest.ini` with `pythonpath = .` so `pytest -v` discovers the `app` package reliably on any machine, then ran all 5 security tests to green (`5 passed`).
- **Commit:** `test: add automated G1-G5 security test suite and THREATS.md`