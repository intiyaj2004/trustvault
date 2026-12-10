from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from app.access import (
    get_document_and_permission,
    require_owner_or_admin,
    sanitize_filename,
)
from app.auth import (
    SESSION_COOKIE_NAME,
    create_session,
    delete_session,
    get_current_user,
    hash_password,
    require_user,
    set_session_cookie,
    verify_password,
)
from app.db import get_conn, run_migrations, verify_audit_chain, write_audit_log

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB


@asynccontextmanager
async def lifespan(app: FastAPI):
    run_migrations()
    yield


app = FastAPI(title="TrustVault", lifespan=lifespan)

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    if get_current_user(request):
        return RedirectResponse("/dashboard", status_code=303)
    return RedirectResponse("/login", status_code=303)


@app.get("/signup", response_class=HTMLResponse)
def signup_page(request: Request):
    if get_current_user(request):
        return RedirectResponse("/dashboard", status_code=303)
    return templates.TemplateResponse(
        request, "signup.html", {"user": None, "error": None}
    )


@app.post("/signup", response_class=HTMLResponse)
def signup_submit(
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
):
    clean_email = email.strip().lower()
    clean_name = full_name.strip()
    if len(password) < 8:
        return templates.TemplateResponse(
            request,
            "signup.html",
            {"user": None, "error": "Password must be at least 8 characters."},
            status_code=400,
        )

    pw_hash = hash_password(password)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM users WHERE email = %s", (clean_email,))
            if cur.fetchone():
                return templates.TemplateResponse(
                    request,
                    "signup.html",
                    {
                        "user": None,
                        "error": "An account with this email already exists.",
                    },
                    status_code=400,
                )
            cur.execute(
                "INSERT INTO users (email, full_name, password_hash) VALUES (%s, %s, %s) RETURNING id",
                (clean_email, clean_name, pw_hash),
            )
            user_id = cur.fetchone()["id"]
            raw_token = create_session(conn, user_id)
            write_audit_log(
                conn, user_id, clean_email, "signup", details="Account created"
            )
        conn.commit()

    response = RedirectResponse("/dashboard", status_code=303)
    set_session_cookie(response, raw_token)
    return response


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if get_current_user(request):
        return RedirectResponse("/dashboard", status_code=303)
    return templates.TemplateResponse(
        request, "login.html", {"user": None, "error": None}
    )


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
):
    clean_email = email.strip().lower()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, email, password_hash FROM users WHERE email = %s",
                (clean_email,),
            )
            user = cur.fetchone()

        if not user or not verify_password(password, user["password_hash"]):
            return templates.TemplateResponse(
                request,
                "login.html",
                {"user": None, "error": "Invalid email or password."},
                status_code=401,
            )

        raw_token = create_session(conn, user["id"])
        write_audit_log(
            conn, user["id"], user["email"], "login", details="User logged in"
        )
        conn.commit()

    response = RedirectResponse("/dashboard", status_code=303)
    set_session_cookie(response, raw_token)
    return response


@app.post("/logout")
def logout(request: Request):
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    user = get_current_user(request)
    with get_conn() as conn:
        delete_session(conn, raw_token)
        if user:
            write_audit_log(
                conn, user["id"], user["email"], "logout", details="User logged out"
            )
        conn.commit()

    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return response


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, msg: Optional[str] = None, err: Optional[str] = None):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, filename, content_type, size_bytes, created_at
                FROM documents
                WHERE owner_id = %s
                ORDER BY created_at DESC
                """,
                (user["id"],),
            )
            owned_docs = cur.fetchall()

            cur.execute(
                """
                SELECT d.id, d.filename, d.size_bytes, s.permission, u.email AS owner_email
                FROM document_shares s
                JOIN documents d ON d.id = s.document_id
                JOIN users u ON u.id = d.owner_id
                WHERE s.shared_with_user_id = %s
                ORDER BY s.created_at DESC
                """,
                (user["id"],),
            )
            shared_docs = cur.fetchall()

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": user,
            "owned_docs": owned_docs,
            "shared_docs": shared_docs,
            "message": msg,
            "error": err,
        },
    )


@app.post("/documents/upload")
async def upload_document(request: Request, file: UploadFile = File(...)):
    user = require_user(request)
    content = await file.read()
    if not content:
        return RedirectResponse(
            "/dashboard?err=" + quote("Cannot upload an empty file."), status_code=303
        )
    if len(content) > MAX_UPLOAD_BYTES:
        return RedirectResponse(
            "/dashboard?err=" + quote("File exceeds the 10 MB limit."), status_code=303
        )

    filename = sanitize_filename(file.filename or "document")
    content_type = file.content_type or "application/octet-stream"

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO documents (owner_id, filename, content_type, size_bytes, content)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id
                """,
                (user["id"], filename, content_type, len(content), content),
            )
            doc_id = cur.fetchone()["id"]
            write_audit_log(
                conn,
                user["id"],
                user["email"],
                "upload",
                document_id=doc_id,
                document_name=filename,
                details=f"Uploaded private document ({len(content)} bytes)",
            )
        conn.commit()

    return RedirectResponse(
        "/dashboard?msg=" + quote(f"Uploaded '{filename}' (private by default)."),
        status_code=303,
    )


@app.get("/documents/{doc_id}/view")
def view_document(doc_id: str, request: Request):
    user = require_user(request)
    with get_conn() as conn:
        doc = get_document_and_permission(conn, doc_id, user, required_level="view")
        write_audit_log(
            conn,
            user["id"],
            user["email"],
            "view",
            document_id=doc["id"],
            document_name=doc["filename"],
            details="Viewed document inline",
        )
        conn.commit()

    headers = {
        "Content-Disposition": f'inline; filename="{doc["filename"]}"',
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
    }
    return Response(
        content=bytes(doc["content"]), media_type=doc["content_type"], headers=headers
    )


@app.get("/documents/{doc_id}/download")
def download_document(doc_id: str, request: Request):
    user = require_user(request)
    with get_conn() as conn:
        doc = get_document_and_permission(conn, doc_id, user, required_level="download")
        write_audit_log(
            conn,
            user["id"],
            user["email"],
            "download",
            document_id=doc["id"],
            document_name=doc["filename"],
            details="Downloaded document",
        )
        conn.commit()

    headers = {
        "Content-Disposition": f'attachment; filename="{doc["filename"]}"',
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
    }
    return Response(
        content=bytes(doc["content"]), media_type=doc["content_type"], headers=headers
    )


@app.get("/documents/{doc_id}/manage", response_class=HTMLResponse)
def manage_document(
    doc_id: str, request: Request, msg: Optional[str] = None, err: Optional[str] = None
):
    user = require_user(request)
    with get_conn() as conn:
        doc = require_owner_or_admin(conn, doc_id, user, action_name="manage")
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT s.shared_with_user_id, s.permission, s.created_at, u.email
                FROM document_shares s
                JOIN users u ON u.id = s.shared_with_user_id
                WHERE s.document_id = %s
                ORDER BY s.created_at DESC
                """,
                (doc["id"],),
            )
            shares = cur.fetchall()

    return templates.TemplateResponse(
        request,
        "manage.html",
        {"user": user, "doc": doc, "shares": shares, "message": msg, "error": err},
    )


@app.post("/documents/{doc_id}/share")
def share_document(
    doc_id: str,
    request: Request,
    email: str = Form(...),
    permission: str = Form(...),
):
    user = require_user(request)
    if permission not in ("view", "download"):
        raise HTTPException(status_code=400, detail="Invalid permission level")

    target_email = email.strip().lower()
    with get_conn() as conn:
        doc = require_owner_or_admin(conn, doc_id, user, action_name="share")

        if target_email == user["email"]:
            return RedirectResponse(
                f"/documents/{doc['id']}/manage?err="
                + quote("You already own this document."),
                status_code=303,
            )

        with conn.cursor() as cur:
            cur.execute("SELECT id, email FROM users WHERE email = %s", (target_email,))
            target = cur.fetchone()
            if not target:
                return RedirectResponse(
                    f"/documents/{doc['id']}/manage?err="
                    + quote(f"No TrustVault user found with email '{target_email}'."),
                    status_code=303,
                )

            cur.execute(
                """
                INSERT INTO document_shares (document_id, shared_with_user_id, permission, created_by)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (document_id, shared_with_user_id)
                DO UPDATE SET permission = EXCLUDED.permission, created_by = EXCLUDED.created_by, created_at = NOW()
                """,
                (doc["id"], target["id"], permission, user["id"]),
            )
            write_audit_log(
                conn,
                user["id"],
                user["email"],
                "share",
                document_id=doc["id"],
                document_name=doc["filename"],
                details=f"Granted '{permission}' access to {target['email']}",
            )
        conn.commit()

    return RedirectResponse(
        f"/documents/{doc['id']}/manage?msg="
        + quote(f"Shared with {target_email} ({permission})."),
        status_code=303,
    )


@app.post("/documents/{doc_id}/revoke")
def revoke_share(
    doc_id: str,
    request: Request,
    target_user_id: str = Form(...),
):
    user = require_user(request)
    with get_conn() as conn:
        doc = require_owner_or_admin(conn, doc_id, user, action_name="revoke")
        with conn.cursor() as cur:
            cur.execute("SELECT email FROM users WHERE id = %s", (target_user_id,))
            target = cur.fetchone()
            target_email = target["email"] if target else target_user_id

            cur.execute(
                "DELETE FROM document_shares WHERE document_id = %s AND shared_with_user_id = %s",
                (doc["id"], target_user_id),
            )
            write_audit_log(
                conn,
                user["id"],
                user["email"],
                "revoke",
                document_id=doc["id"],
                document_name=doc["filename"],
                details=f"Revoked access from {target_email}",
            )
        conn.commit()

    return RedirectResponse(
        f"/documents/{doc['id']}/manage?msg="
        + quote(f"Revoked access for {target_email} immediately."),
        status_code=303,
    )


@app.post("/documents/{doc_id}/delete")
def delete_document(doc_id: str, request: Request):
    user = require_user(request)
    with get_conn() as conn:
        doc = require_owner_or_admin(conn, doc_id, user, action_name="delete")
        with conn.cursor() as cur:
            cur.execute("DELETE FROM documents WHERE id = %s", (doc["id"],))
            write_audit_log(
                conn,
                user["id"],
                user["email"],
                "delete",
                document_id=doc["id"],
                document_name=doc["filename"],
                details="Deleted document (audit trail preserved)",
            )
        conn.commit()

    return RedirectResponse(
        "/dashboard?msg=" + quote(f"Deleted '{doc['filename']}'."), status_code=303
    )


@app.get("/audit", response_class=HTMLResponse)
def audit_trail(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)

    with get_conn() as conn:
        chain_valid, total_entries = verify_audit_chain(conn)
        with conn.cursor() as cur:
            if user["role"] == "admin":
                cur.execute("""
                    SELECT id, actor_email, action, document_id, document_name, details, created_at, entry_hash
                    FROM audit_logs
                    ORDER BY id DESC
                    LIMIT 200
                    """)
            else:
                cur.execute(
                    """
                    SELECT a.id, a.actor_email, a.action, a.document_id, a.document_name, a.details, a.created_at, a.entry_hash
                    FROM audit_logs a
                    LEFT JOIN documents d ON d.id = a.document_id
                    WHERE d.owner_id = %s
                       OR a.actor_id = %s
                       OR a.document_id IN (
                           SELECT document_id FROM audit_logs WHERE actor_id = %s AND action = 'upload'
                       )
                    ORDER BY a.id DESC
                    LIMIT 200
                    """,
                    (user["id"], user["id"], user["id"]),
                )
            logs = cur.fetchall()

    return templates.TemplateResponse(
        request,
        "audit.html",
        {
            "user": user,
            "logs": logs,
            "chain_valid": chain_valid,
            "total_entries": total_entries,
        },
    )
