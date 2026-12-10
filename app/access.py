import re
import uuid
from typing import Optional

from fastapi import HTTPException

from app.db import write_audit_log


def parse_uuid(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise HTTPException(status_code=404, detail="Document not found")


def sanitize_filename(filename: str) -> str:
    name = (filename or "document").replace("\\", "/").split("/")[-1]
    name = re.sub(r'[\r\n";]+', "_", name).strip()
    return name or "document"


def get_document_and_permission(
    conn,
    doc_id: str,
    user: dict,
    required_level: str,
) -> dict:
    """
    Server-side authorization check (G1, G2, G3).
    required_level: 'view' or 'download'
    Returns the document row if authorized; otherwise logs access_denied and raises 403/404.
    """
    valid_doc_id = parse_uuid(doc_id)

    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, owner_id, filename, content_type, size_bytes, content, created_at FROM documents WHERE id = %s",
            (valid_doc_id,),
        )
        doc = cur.fetchone()

    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    # Owner or admin always has full access
    if str(doc["owner_id"]) == str(user["id"]) or user["role"] == "admin":
        return doc

    # Check live share record in PostgreSQL (instant revocation: if deleted, row is gone)
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT permission FROM document_shares
            WHERE document_id = %s AND shared_with_user_id = %s
            """,
            (valid_doc_id, user["id"]),
        )
        share = cur.fetchone()

    if not share:
        write_audit_log(
            conn,
            user["id"],
            user["email"],
            "access_denied",
            document_id=doc["id"],
            document_name=doc["filename"],
            details=f"Denied {required_level}: no active share",
        )
        conn.commit()
        raise HTTPException(
            status_code=403, detail="You do not have access to this document"
        )

    if required_level == "download" and share["permission"] != "download":
        write_audit_log(
            conn,
            user["id"],
            user["email"],
            "access_denied",
            document_id=doc["id"],
            document_name=doc["filename"],
            details="Denied download: user only has view permission",
        )
        conn.commit()
        raise HTTPException(
            status_code=403,
            detail="Your permission level is view-only; download is forbidden",
        )

    return doc


def require_owner_or_admin(conn, doc_id: str, user: dict, action_name: str) -> dict:
    """Server-side owner-only check (G4)."""
    valid_doc_id = parse_uuid(doc_id)
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, owner_id, filename FROM documents WHERE id = %s",
            (valid_doc_id,),
        )
        doc = cur.fetchone()

    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    if str(doc["owner_id"]) != str(user["id"]) and user["role"] != "admin":
        write_audit_log(
            conn,
            user["id"],
            user["email"],
            "access_denied",
            document_id=doc["id"],
            document_name=doc["filename"],
            details=f"Denied {action_name}: not document owner",
        )
        conn.commit()
        raise HTTPException(
            status_code=403, detail="Only the document owner can perform this action"
        )

    return doc
