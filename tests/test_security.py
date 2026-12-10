import uuid
import psycopg
import pytest
from fastapi.testclient import TestClient

from app.db import get_conn, verify_audit_chain
from app.main import app


def signup_client(prefix: str) -> tuple[TestClient, str, str]:
    """Creates a fresh user + isolated TestClient session and returns (client, email, user_id)."""
    client = TestClient(app)
    email = f"{prefix}_{uuid.uuid4().hex[:8]}@test.local"
    res = client.post(
        "/signup",
        data={
            "full_name": f"Test {prefix}",
            "email": email,
            "password": "Password123!",
        },
        follow_redirects=False,
    )
    assert res.status_code == 303
    assert "tv_session" in client.cookies

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM users WHERE email = %s", (email,))
            user_id = str(cur.fetchone()["id"])

    return client, email, user_id


def upload_private_doc(
    client: TestClient,
    filename: str = "secret.txt",
    content: bytes = b"top-secret-data",
) -> str:
    res = client.post(
        "/documents/upload",
        files={"file": (filename, content, "text/plain")},
        follow_redirects=False,
    )
    assert res.status_code == 303

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM documents WHERE filename = %s ORDER BY created_at DESC LIMIT 1",
                (filename,),
            )
            return str(cur.fetchone()["id"])


def test_g1_no_unauthorised_access():
    """G1: Unauthenticated users and non-shared users cannot reach a private document."""
    owner_client, _, _ = signup_client("owner_g1")
    stranger_client, _, _ = signup_client("stranger_g1")
    anon_client = TestClient(app)

    doc_id = upload_private_doc(owner_client, filename=f"g1_{uuid.uuid4().hex[:6]}.txt")

    # Unauthenticated requests must be rejected with 401
    assert anon_client.get(f"/documents/{doc_id}/view").status_code == 401
    assert anon_client.get(f"/documents/{doc_id}/download").status_code == 401

    # Another logged-in user who was never granted access must get 403
    assert stranger_client.get(f"/documents/{doc_id}/view").status_code == 403
    assert stranger_client.get(f"/documents/{doc_id}/download").status_code == 403

    # Guessing a random or malformed document ID must return 404
    assert stranger_client.get(f"/documents/{uuid.uuid4()}/view").status_code == 404
    assert stranger_client.get("/documents/not-a-uuid/view").status_code == 404


def test_g2_immediate_revocation():
    """G2: Once revoked, previously working view/download URLs fail immediately with 403."""
    owner_client, _, _ = signup_client("owner_g2")
    colleague_client, colleague_email, colleague_id = signup_client("colleague_g2")

    doc_id = upload_private_doc(owner_client, filename=f"g2_{uuid.uuid4().hex[:6]}.txt")

    # Share with download access
    share_res = owner_client.post(
        f"/documents/{doc_id}/share",
        data={"email": colleague_email, "permission": "download"},
        follow_redirects=False,
    )
    assert share_res.status_code == 303

    # Colleague can view and download right now, with no-store cache headers
    view_res = colleague_client.get(f"/documents/{doc_id}/view")
    assert view_res.status_code == 200
    assert "no-store" in view_res.headers.get("cache-control", "")

    dl_res = colleague_client.get(f"/documents/{doc_id}/download")
    assert dl_res.status_code == 200
    assert dl_res.content == b"top-secret-data"

    # Owner revokes access
    revoke_res = owner_client.post(
        f"/documents/{doc_id}/revoke",
        data={"target_user_id": colleague_id},
        follow_redirects=False,
    )
    assert revoke_res.status_code == 303

    # The exact same URLs must immediately fail with 403
    assert colleague_client.get(f"/documents/{doc_id}/view").status_code == 403
    assert colleague_client.get(f"/documents/{doc_id}/download").status_code == 403


def test_g3_permission_levels_enforced_server_side():
    """G3: A user with 'view' permission can view inline but gets 403 on /download."""
    owner_client, _, _ = signup_client("owner_g3")
    viewer_client, viewer_email, _ = signup_client("viewer_g3")

    doc_id = upload_private_doc(owner_client, filename=f"g3_{uuid.uuid4().hex[:6]}.txt")

    owner_client.post(
        f"/documents/{doc_id}/share",
        data={"email": viewer_email, "permission": "view"},
        follow_redirects=False,
    )

    view_res = viewer_client.get(f"/documents/{doc_id}/view")
    assert view_res.status_code == 200
    assert "inline" in view_res.headers.get("content-disposition", "")

    # Direct API/URL call to /download must be refused by the server
    dl_res = viewer_client.get(f"/documents/{doc_id}/download")
    assert dl_res.status_code == 403


def test_g4_owner_only_controls():
    """G4: Non-owners (even with download access) cannot manage, share, revoke, or delete."""
    owner_client, _, _ = signup_client("owner_g4")
    shared_client, shared_email, shared_id = signup_client("shared_g4")
    third_client, third_email, _ = signup_client("third_g4")

    doc_id = upload_private_doc(owner_client, filename=f"g4_{uuid.uuid4().hex[:6]}.txt")

    # Give shared_client download access
    owner_client.post(
        f"/documents/{doc_id}/share",
        data={"email": shared_email, "permission": "download"},
        follow_redirects=False,
    )

    # Shared user tries to manage, re-share, revoke, or delete -> all must return 403
    assert shared_client.get(f"/documents/{doc_id}/manage").status_code == 403
    assert (
        shared_client.post(
            f"/documents/{doc_id}/share",
            data={"email": third_email, "permission": "view"},
        ).status_code
        == 403
    )
    assert (
        shared_client.post(
            f"/documents/{doc_id}/revoke",
            data={"target_user_id": shared_id},
        ).status_code
        == 403
    )
    assert shared_client.post(f"/documents/{doc_id}/delete").status_code == 403

    # Owner can still delete their own document
    del_res = owner_client.post(f"/documents/{doc_id}/delete", follow_redirects=False)
    assert del_res.status_code == 303


def test_g5_audit_trail_complete_and_append_only():
    """G5: Actions are logged in a valid SHA-256 chain and DB trigger blocks UPDATE/DELETE."""
    owner_client, owner_email, _ = signup_client("owner_g5")
    colleague_client, colleague_email, colleague_id = signup_client("colleague_g5")

    doc_id = upload_private_doc(owner_client, filename=f"g5_{uuid.uuid4().hex[:6]}.txt")
    owner_client.post(
        f"/documents/{doc_id}/share",
        data={"email": colleague_email, "permission": "view"},
    )
    colleague_client.get(f"/documents/{doc_id}/view")
    owner_client.post(
        f"/documents/{doc_id}/revoke", data={"target_user_id": colleague_id}
    )

    # Verify audit entries exist for this document
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT action FROM audit_logs WHERE document_id = %s ORDER BY id ASC",
                (doc_id,),
            )
            actions = [r["action"] for r in cur.fetchall()]
        assert "upload" in actions
        assert "share" in actions
        assert "view" in actions
        assert "revoke" in actions

        # Verify cryptographic hash chain across the entire audit table
        chain_valid, total = verify_audit_chain(conn)
        assert chain_valid is True
        assert total >= 4

        # Verify database trigger physically blocks UPDATE and DELETE on audit_logs
        with pytest.raises(psycopg.errors.RaiseException):
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE audit_logs SET details = 'tampered' WHERE document_id = %s",
                    (doc_id,),
                )
        conn.rollback()

        with pytest.raises(psycopg.errors.RaiseException):
            with conn.cursor() as cur:
                cur.execute("DELETE FROM audit_logs WHERE document_id = %s", (doc_id,))
        conn.rollback()
