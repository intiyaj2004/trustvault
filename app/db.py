import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL environment variable is not set.")


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def run_migrations():
    migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
    sql_files = sorted(migrations_dir.glob("*.sql"))
    with get_conn() as conn:
        with conn.cursor() as cur:
            for sql_file in sql_files:
                cur.execute(sql_file.read_text(encoding="utf-8"))
        conn.commit()


def compute_audit_hash(
    prev_hash: str,
    actor_email: str,
    action: str,
    document_id: Optional[str],
    document_name: Optional[str],
    details: str,
    created_at_iso: str,
) -> str:
    payload = "|".join(
        [
            prev_hash,
            actor_email,
            action,
            str(document_id or ""),
            str(document_name or ""),
            details,
            created_at_iso,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def write_audit_log(
    conn,
    actor_id: Optional[str],
    actor_email: str,
    action: str,
    document_id: Optional[str] = None,
    document_name: Optional[str] = None,
    details: str = "",
):
    """Appends a hash-chained audit entry inside the current DB transaction."""
    with conn.cursor() as cur:
        # Advisory lock prevents race conditions on prev_hash under concurrent requests
        cur.execute("SELECT pg_advisory_xact_lock(99887766)")
        cur.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        prev_hash = row["entry_hash"] if row else "GENESIS"

        now_utc = datetime.now(timezone.utc)
        now_iso = now_utc.isoformat()
        entry_hash = compute_audit_hash(
            prev_hash=prev_hash,
            actor_email=actor_email,
            action=action,
            document_id=str(document_id) if document_id else None,
            document_name=document_name,
            details=details,
            created_at_iso=now_iso,
        )

        cur.execute(
            """
            INSERT INTO audit_logs
                (actor_id, actor_email, action, document_id, document_name, details, created_at, prev_hash, entry_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                actor_id,
                actor_email,
                action,
                document_id,
                document_name,
                details,
                now_utc,
                prev_hash,
                entry_hash,
            ),
        )


def verify_audit_chain(conn) -> tuple[bool, int]:
    """Verifies every row's SHA-256 link from GENESIS to the latest entry."""
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM audit_logs ORDER BY id ASC")
        rows = cur.fetchall()

    expected_prev = "GENESIS"
    for row in rows:
        if row["prev_hash"] != expected_prev:
            return False, len(rows)
        recomputed = compute_audit_hash(
            prev_hash=row["prev_hash"],
            actor_email=row["actor_email"],
            action=row["action"],
            document_id=str(row["document_id"]) if row["document_id"] else None,
            document_name=row["document_name"],
            details=row["details"],
            created_at_iso=row["created_at"].astimezone(timezone.utc).isoformat(),
        )
        if recomputed != row["entry_hash"]:
            return False, len(rows)
        expected_prev = row["entry_hash"]

    return True, len(rows)
