# TrustVault

TrustVault is a secure document-sharing web application built with **FastAPI**, **Jinja2**, and **PostgreSQL**. Every access check is enforced on the server, revocations take effect immediately, and every security-relevant action is recorded in a tamper-evident, append-only audit trail.

## Security Guarantees
- **G1 — No unauthorised access:** Private by default, random UUID document IDs, server-side DB sessions (`HttpOnly` cookies), and file bytes stored in PostgreSQL `BYTEA` (no public static file URLs).
- **G2 — Immediate revocation:** Permissions are queried live from PostgreSQL on every request, with `Cache-Control: no-store` headers. Deleting a share blocks previously working `/view` and `/download` URLs immediately.
- **G3 — Permission levels enforced server-side:** `view`-only users can open `/view` (`inline`) but receive `403 Forbidden` if they call `/download` directly.
- **G4 — Owner-only controls:** Only the document owner (or an admin) can manage, share, revoke, or delete a document.
- **G5 — Tamper-evident append-only audit trail:** Every action (`signup`, `login`, `logout`, `upload`, `share`, `revoke`, `view`, `download`, `delete`, `access_denied`) is SHA-256 hash-chained (`prev_hash` -> `entry_hash`) and protected by a PostgreSQL `BEFORE UPDATE OR DELETE` trigger.

## Project Structure
- `app/main.py` — FastAPI routes for auth, documents, sharing, revocation, delete, and audit trail
- `app/access.py` — Centralized server-side authorization (`get_document_and_permission`, `require_owner_or_admin`)
- `app/auth.py` — `bcrypt` password hashing and server-side DB session handling
- `app/db.py` — PostgreSQL connection, migrations, hash-chained audit writer, and chain verifier
- `migrations/001_init.sql` — Schema and append-only database trigger
- `tests/test_security.py` — Automated `pytest` suite proving G1–G5
- `THREATS.md` — Threat model mapped to code and tests
- `PROMPTS.md` — Dated log of AI mistakes and manual fixes

## Run Locally
```bash
git clone <repo-url>
cd trustvault
python -m venv venv
# Windows: venv\Scripts\activate  |  Mac/Linux: source venv/bin/activate
pip install -r requirements.txt