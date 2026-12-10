from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.auth import (
    SESSION_COOKIE_NAME,
    create_session,
    delete_session,
    get_current_user,
    hash_password,
    set_session_cookie,
    verify_password,
)
from app.db import get_conn, run_migrations, write_audit_log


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
def dashboard(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "dashboard.html", {"user": user})
