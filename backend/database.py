import re
import hashlib
import base64
import secrets
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path("database/depguard.db")


def _get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                overall_risk TEXT NOT NULL,
                total_checked INTEGER NOT NULL,
                vulnerable_packages INTEGER NOT NULL,
                total_vulnerabilities INTEGER NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS typosquat_dismissals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_key TEXT NOT NULL,
            package_name TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_key, package_name)
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """
        )

        scan_cols = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
        if "file_type" not in scan_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN file_type TEXT DEFAULT 'requirements.txt'")

        for col in ("repo_url", "repo_branch", "pr_url"):
            if col not in scan_cols:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {col} TEXT")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS github_connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_key TEXT NOT NULL UNIQUE,
                encrypted_token TEXT NOT NULL,
                github_username TEXT,
                created_at TEXT NOT NULL
            )
            """
        )

        conn.commit()

        cols = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "avatar_url" not in cols:
         conn.execute("ALTER TABLE users ADD COLUMN avatar_url TEXT")


def save_scan(
    filename: str,
    parsed: dict,
    security_report: dict,
    remediation: dict,
    ai_briefing: dict | None,
    project_context: str | None = None,
    repo_url: str | None = None,
    repo_branch: str | None = None,
    pr_url: str | None = None,
) -> int:
    summary = security_report.get("summary", {})
    payload = {
        "filename": filename,
        "project_context": project_context,
        "parsed": parsed,
        "security_report": security_report,
        "remediation": remediation,
        "ai_briefing": ai_briefing,
        "repo_url": repo_url,
        "repo_branch": repo_branch,
        "pr_url": pr_url,
    }
    created_at = datetime.now(timezone.utc).isoformat()

    with _get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                filename,
                overall_risk,
                total_checked,
                vulnerable_packages,
                total_vulnerabilities,
                result_json,
                created_at,
                repo_url,
                repo_branch,
                pr_url
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                filename,
                summary.get("overall_risk", "UNKNOWN"),
                summary.get("total_checked", 0),
                summary.get("vulnerable_packages", 0),
                summary.get("total_vulnerabilities", 0),
                json.dumps(payload),
                created_at,
                repo_url,
                repo_branch,
                pr_url,
            ),
        )

        conn.commit()
        return cursor.lastrowid


def get_scan_history(limit: int = 20) -> list[dict]:
    with _get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, filename, overall_risk, total_checked,
                   vulnerable_packages, total_vulnerabilities, created_at,
                   repo_url, repo_branch, pr_url
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]


def get_scan_by_id(scan_id: int) -> dict | None:
    with _get_connection() as conn:
        row = conn.execute(
            "SELECT id, result_json, created_at FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
        if not row:
            return None
        data = json.loads(row["result_json"])
        data["scan_id"] = row["id"]
        data["created_at"] = row["created_at"]
        return data


def update_scan_ai_briefing(scan_id: int, ai_briefing: dict) -> bool:
    with _get_connection() as conn:
        row = conn.execute(
            "SELECT result_json FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
        if not row:
            return False

        data = json.loads(row["result_json"])
        data["ai_briefing"] = ai_briefing

        conn.execute(
            "UPDATE scans SET result_json = ? WHERE id = ?",
            (json.dumps(data), scan_id),
        )
        conn.commit()
        return True


def _hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}${digest.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, hash_hex = stored.split("$", 1)
        salt = bytes.fromhex(salt_hex)
        expected = _hash_password(password, salt).split("$", 1)[1]
        return hmac.compare_digest(expected, hash_hex)
    except Exception:
        return False


def create_user(name: str, email: str, password: str) -> dict | None:
    email_norm = email.strip().lower()
    pw_hash = _hash_password(password)
    created_at = datetime.now(timezone.utc).isoformat()
    try:
        with _get_connection() as conn:
            cursor = conn.execute(
                "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (name.strip(), email_norm, pw_hash, created_at),
            )
            conn.commit()
            return {"id": cursor.lastrowid, "name": name.strip(), "email": email_norm}
    except sqlite3.IntegrityError:
        return None


def authenticate_user(email: str, password: str) -> dict | None:
    email_norm = email.strip().lower()
    with _get_connection() as conn:
        row = conn.execute(
            "SELECT id, name, email, password_hash FROM users WHERE email = ?",
            (email_norm,),
        ).fetchone()
        if not row or not _verify_password(password, row["password_hash"]):
            return None
        return {"id": row["id"], "name": row["name"], "email": row["email"]}


def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    created_at = datetime.now(timezone.utc).isoformat()
    with _get_connection() as conn:
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
            (token, user_id, created_at),
        )
        conn.commit()
    return token


def get_user_by_token(token: str) -> dict | None:
    with _get_connection() as conn:
        row = conn.execute(
            """
            SELECT u.id, u.name, u.email
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
        return dict(row) if row else None


def delete_session(token: str) -> None:
    with _get_connection() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()

def upsert_google_user(name: str, email: str, avatar_url: str | None = None) -> dict:
    email_norm = email.strip().lower()
    created_at = datetime.now(timezone.utc).isoformat()
    with _get_connection() as conn:
        row = conn.execute(
            "SELECT id, name, email, avatar_url FROM users WHERE email = ?",
            (email_norm,),
        ).fetchone()
        if row:
            conn.execute(
                "UPDATE users SET name = ?, avatar_url = COALESCE(?, avatar_url) WHERE id = ?",
                (name.strip(), avatar_url, row["id"]),
            )
            conn.commit()
            return {
                "id": row["id"],
                "name": name.strip(),
                "email": email_norm,
                "avatar_url": avatar_url or row["avatar_url"],
            }

        # Random unusable password hash for Google-only accounts
        pw_hash = _hash_password(secrets.token_urlsafe(32))
        cursor = conn.execute(
            "INSERT INTO users (name, email, password_hash, avatar_url, created_at) VALUES (?, ?, ?, ?, ?)",
            (name.strip(), email_norm, pw_hash, avatar_url, created_at),
        )
        conn.commit()
        return {
            "id": cursor.lastrowid,
            "name": name.strip(),
            "email": email_norm,
            "avatar_url": avatar_url,
        }

_KEY_FILE = Path("database/.secret.key")


def _get_encryption_key() -> bytes:
    env_secret = os.getenv("DEPGUARD_SECRET", "").strip()
    if env_secret:
        return hashlib.sha256(env_secret.encode("utf-8")).digest()
    _KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not _KEY_FILE.exists():
        _KEY_FILE.write_bytes(os.urandom(32))
    return hashlib.sha256(_KEY_FILE.read_bytes()).digest()


def encrypt_token(plaintext: str) -> str:
    key = _get_encryption_key()
    nonce = os.urandom(16)
    data = plaintext.encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream.extend(hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    cipher = bytes(b ^ s for b, s in zip(data, stream[: len(data)]))
    mac = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + mac + cipher).decode("ascii")


def decrypt_token(token_b64: str) -> str | None:
    try:
        raw = base64.urlsafe_b64decode(token_b64.encode("ascii"))
        nonce, mac, cipher = raw[:16], raw[16:48], raw[48:]
        key = _get_encryption_key()
        expected = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected):
            return None
        stream = bytearray()
        counter = 0
        while len(stream) < len(cipher):
            stream.extend(hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest())
            counter += 1
        return bytes(b ^ s for b, s in zip(cipher, stream[: len(cipher)])).decode("utf-8")
    except Exception:
        return None


def save_github_token(client_key: str, token: str, username: str | None) -> None:
    enc = encrypt_token(token)
    now = datetime.now(timezone.utc).isoformat()
    with _get_connection() as conn:
        conn.execute(
            """
            INSERT INTO github_connections (client_key, encrypted_token, github_username, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(client_key) DO UPDATE SET
                encrypted_token = excluded.encrypted_token,
                github_username = excluded.github_username,
                created_at = excluded.created_at
            """,
            (client_key, enc, username, now),
        )
        conn.commit()


def get_github_connection(client_key: str) -> dict | None:
    with _get_connection() as conn:
        row = conn.execute(
            "SELECT encrypted_token, github_username, created_at FROM github_connections WHERE client_key = ?",
            (client_key,),
        ).fetchone()
        if not row:
            return None
        tok = decrypt_token(row["encrypted_token"])
        if not tok:
            return None
        return {"token": tok, "username": row["github_username"], "created_at": row["created_at"]}


def delete_github_connection(client_key: str) -> None:
    with _get_connection() as conn:
        conn.execute("DELETE FROM github_connections WHERE client_key = ?", (client_key,))
        conn.commit()


def update_scan_pr_url(scan_id: int, pr_url: str, branch: str) -> None:
    with _get_connection() as conn:
        row = conn.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return
        data = json.loads(row["result_json"])
        data["pr_url"] = pr_url
        data["repo_branch"] = branch
        conn.execute(
            "UPDATE scans SET pr_url = ?, repo_branch = ?, result_json = ? WHERE id = ?",
            (pr_url, branch, json.dumps(data), scan_id),
        )
        conn.commit()

def save_typosquat_dismissal(user_key: str, package_name: str) -> None:
    norm = re.sub(r"[-_.]+", "-", package_name).lower().strip("-")
    with _get_connection() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO typosquat_dismissals (user_key, package_name) VALUES (?, ?)",
            (user_key or "guest", norm),
        )
        conn.commit()


def get_typosquat_dismissals(user_key: str) -> list[str]:
    with _get_connection() as conn:
        rows = conn.execute(
            "SELECT package_name FROM typosquat_dismissals WHERE user_key = ?",
            (user_key or "guest",),
        ).fetchall()
        return [r[0] for r in rows]