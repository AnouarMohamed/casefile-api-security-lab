"""Synthetic incident-report API with two explicit authorization policies."""

import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field


MODE = os.environ.get("LAB_MODE", "after")
if MODE not in {"before", "after"}:
    raise RuntimeError("LAB_MODE must be before or after")
DB = Path(os.environ.get("LAB_DB", "/tmp/casefile.db"))
app = FastAPI(title="Casefile API", version="1.0.0")


def password_hash(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()


@contextmanager
def connection():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    try:
        yield db
        db.commit()
    finally:
        db.close()


def seed():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with connection() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                salt TEXT NOT NULL, password_hash TEXT NOT NULL,
                role TEXT NOT NULL, bio TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY, owner_id TEXT NOT NULL,
                title TEXT NOT NULL, body TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS grants (
                report_id TEXT NOT NULL, user_id TEXT NOT NULL,
                PRIMARY KEY(report_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS tokens (
                token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at TEXT NOT NULL, actor TEXT NOT NULL,
                action TEXT NOT NULL, resource TEXT NOT NULL, outcome TEXT NOT NULL
            );
        """)
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        for user_id, username, role in [
            ("u-alice", "alice", "investigator"),
            ("u-bob", "bob", "reviewer"),
            ("u-eve", "eve", "investigator"),
            ("u-admin", "admin", "admin"),
        ]:
            salt = secrets.token_hex(16)
            db.execute(
                "INSERT INTO users VALUES (?, ?, ?, ?, ?, '')",
                (user_id, username, salt, password_hash("demo-password", salt), role),
            )
        for number in range(1, 121):
            report_id = f"r-{number:03d}"
            db.execute(
                "INSERT INTO reports VALUES (?, ?, ?, ?)",
                (report_id, "u-alice", f"Synthetic incident {report_id.upper()}",
                 "Training data: isolated report body."),
            )
        db.execute("INSERT INTO grants VALUES ('r-001', 'u-bob')")


seed()


class Credentials(BaseModel):
    username: str
    password: str


class ProfilePatch(BaseModel):
    bio: str | None = Field(default=None, max_length=240)
    role: str | None = None


class ReportPatch(BaseModel):
    title: str = Field(min_length=1, max_length=120)


def audit(db, actor: str, action: str, resource: str, outcome: str):
    db.execute(
        "INSERT INTO audit (at, actor, action, resource, outcome) VALUES (?, ?, ?, ?, ?)",
        (datetime.now(timezone.utc).isoformat(), actor, action, resource, outcome),
    )


def current_user(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Authentication required")
    token = authorization.removeprefix("Bearer ")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with connection() as db:
        user = db.execute(
            "SELECT users.* FROM users JOIN tokens ON users.id = tokens.user_id WHERE tokens.token_hash = ?",
            (token_hash,),
        ).fetchone()
        if user is None:
            raise HTTPException(401, "Invalid token")
        return dict(user)


@app.get("/health")
def health():
    return {"status": "ok", "mode": MODE}


@app.post("/auth/login")
def login(body: Credentials):
    with connection() as db:
        user = db.execute("SELECT * FROM users WHERE username = ?", (body.username,)).fetchone()
        if user is None or not hmac.compare_digest(
            user["password_hash"], password_hash(body.password, user["salt"])
        ):
            raise HTTPException(401, "Invalid credentials")
        token = secrets.token_urlsafe(32)
        db.execute("INSERT INTO tokens VALUES (?, ?)", (hashlib.sha256(token.encode()).hexdigest(), user["id"]))
        return {"access_token": token, "token_type": "bearer"}


@app.get("/reports/{report_id}")
def get_report(report_id: str, user=Depends(current_user)):
    with connection() as db:
        report = db.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if report is None:
            raise HTTPException(404, "Report not found")
        grant = db.execute(
            "SELECT 1 FROM grants WHERE report_id = ? AND user_id = ?", (report_id, user["id"])
        ).fetchone()
        allowed = report["owner_id"] == user["id"] or grant is not None
        if MODE == "after" and not allowed:
            audit(db, user["username"], "read_report", report_id, "denied")
            db.commit()
            raise HTTPException(403, "Access denied")
        audit(db, user["username"], "read_report", report_id, "allowed")
        return {"id": report["id"], "owner_id": report["owner_id"], "title": report["title"], "body": report["body"]}


@app.get("/users/me")
def profile(user=Depends(current_user)):
    result = {"username": user["username"], "role": user["role"], "bio": user["bio"]}
    if MODE == "before":
        result["password_hash"] = user["password_hash"]
    return result


@app.put("/reports/{report_id}")
def update_report(report_id: str, body: ReportPatch, user=Depends(current_user)):
    with connection() as db:
        report = db.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if report is None:
            raise HTTPException(404, "Report not found")
        if MODE == "after" and report["owner_id"] != user["id"]:
            audit(db, user["username"], "update_report", report_id, "denied")
            db.commit()
            raise HTTPException(403, "Only the owner can update this report")
        db.execute("UPDATE reports SET title = ? WHERE id = ?", (body.title, report_id))
        audit(db, user["username"], "update_report", report_id, "allowed")
        return {"id": report_id, "title": body.title}


@app.get("/reports")
def list_reports(page: int = 1, per_page: int = 20, user=Depends(current_user)):
    if page < 1 or per_page < 1:
        raise HTTPException(422, "Pagination values must be positive")
    effective_page_size = per_page if MODE == "before" else min(per_page, 50)
    with connection() as db:
        reports = db.execute(
            "SELECT id, title FROM reports WHERE owner_id = ? OR id IN "
            "(SELECT report_id FROM grants WHERE user_id = ?) ORDER BY id LIMIT ? OFFSET ?",
            (user["id"], user["id"], effective_page_size, (page - 1) * effective_page_size),
        ).fetchall()
        return {"page": page, "per_page": effective_page_size,
                "data": [dict(report) for report in reports]}


@app.patch("/users/me")
def update_profile(body: ProfilePatch, user=Depends(current_user)):
    with connection() as db:
        if body.bio is not None:
            db.execute("UPDATE users SET bio = ? WHERE id = ?", (body.bio, user["id"]))
        if body.role is not None and MODE == "before":
            db.execute("UPDATE users SET role = ? WHERE id = ?", (body.role, user["id"]))
        if body.role is not None and MODE == "after":
            audit(db, user["username"], "change_role", user["id"], "denied")
        updated = db.execute("SELECT username, role, bio FROM users WHERE id = ?", (user["id"],)).fetchone()
        return dict(updated)


@app.get("/admin/reports")
def admin_reports(user=Depends(current_user)):
    with connection() as db:
        if MODE == "after" and user["role"] != "admin":
            audit(db, user["username"], "export_reports", "all", "denied")
            db.commit()
            raise HTTPException(403, "Admin role required")
        audit(db, user["username"], "export_reports", "all", "allowed")
        return [dict(row) for row in db.execute("SELECT id, owner_id, title FROM reports ORDER BY id")]


@app.get("/admin/audit")
def audit_events(user=Depends(current_user)):
    if user["role"] != "admin":
        raise HTTPException(403, "Admin role required")
    with connection() as db:
        return [dict(row) for row in db.execute("SELECT at, actor, action, resource, outcome FROM audit ORDER BY id")]
