import os
import json
import hmac
import time
import uuid
import base64
import shutil
import hashlib
import secrets
import sqlite3
import mimetypes
from pathlib import Path
from functools import wraps
from urllib.parse import unquote
from flask import (
    Flask, request, jsonify, render_template,
    send_file, abort, make_response
)
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix

# =========================================================
# CONFIGURATION
# =========================================================
BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = Path(os.environ.get("STORAGE_DIR", BASE_DIR / "storage"))
UPLOAD_DIR = STORAGE_DIR / "uploads"
LOGO_DIR = STORAGE_DIR / "logo"
DB_PATH = STORAGE_DIR / "archive.db"

STORAGE_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
LOGO_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024 * 1024  # 2 GB

SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-dit-secret-key-2026")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "BENG25COE")


# =========================================================
# DATABASE SETUP & SAFE MIGRATION (SQLite)
# =========================================================
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                size INTEGER NOT NULL,
                mime_type TEXT NOT NULL,
                semester TEXT NOT NULL,
                category TEXT NOT NULL,
                module TEXT NOT NULL,
                description TEXT DEFAULT '',
                visibility TEXT DEFAULT 'public',
                share_token TEXT UNIQUE NOT NULL,
                downloads INTEGER DEFAULT 0,
                uploaded_by TEXT DEFAULT 'Admin',
                created_at INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS contributors (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                passcode_hash TEXT UNIQUE NOT NULL,
                active INTEGER DEFAULT 1,
                created_at INTEGER NOT NULL
            )
        """)
        # Safe column migration if upgrading existing DB
        cols = [r[1] for r in conn.execute("PRAGMA table_info(files)").fetchall()]
        if "uploaded_by" not in cols:
            conn.execute("ALTER TABLE files ADD COLUMN uploaded_by TEXT DEFAULT 'Admin'")
        conn.commit()


init_db()


# =========================================================
# AUTHENTICATION HELPERS (Admin + Allowed Contributors)
# =========================================================
def hash_passcode(code: str) -> str:
    return hmac.new(SECRET_KEY.encode(), code.strip().encode(), hashlib.sha256).hexdigest()


def sign_session(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    b64 = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    sig = hmac.new(SECRET_KEY.encode(), b64.encode(), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_session(token: str):
    if not token or "." not in token:
        return None
    try:
        b64, sig = token.rsplit(".", 1)
        expected = hmac.new(SECRET_KEY.encode(), b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode())
        if int(data.get("exp", 0)) <= int(time.time()):
            return None

        role = data.get("role")
        if role == "admin":
            return {"role": "admin", "id": "admin", "name": "Owner (Admin)"}
        if role == "contributor":
            cid = data.get("id")
            with get_db() as conn:
                row = conn.execute(
                    "SELECT id, name, active FROM contributors WHERE id = ?", (cid,)
                ).fetchone()
            if row and row["active"] == 1:
                return {"role": "contributor", "id": row["id"], "name": row["name"]}
        return None
    except Exception:
        return None


def get_current_user():
    return verify_session(request.cookies.get("dit_session", ""))


def is_admin_request() -> bool:
    u = get_current_user()
    return bool(u and u["role"] == "admin")


def can_upload_request() -> bool:
    u = get_current_user()
    return bool(u and u["role"] in ("admin", "contributor"))


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not is_admin_request():
            return jsonify({"error": "Admin login required."}), 401
        return fn(*args, **kwargs)
    return wrapper


def upload_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not can_upload_request():
            return jsonify({"error": "Authorized upload access required."}), 401
        return fn(*args, **kwargs)
    return wrapper


def set_session_cookie(resp, payload: dict):
    token = sign_session(payload)
    is_https = request.is_secure or request.headers.get("X-Forwarded-Proto") == "https"
    resp.set_cookie(
        "dit_session",
        token,
        httponly=True,
        samesite="Lax",
        secure=is_https,
        max_age=7 * 24 * 3600,
    )
    return resp


def row_to_dict(row):
    keys = row.keys()
    return {
        "id": row["id"],
        "name": row["original_name"],
        "size": row["size"],
        "type": row["mime_type"],
        "semester": row["semester"],
        "category": row["category"],
        "module": row["module"],
        "description": row["description"],
        "visibility": row["visibility"],
        "share_token": row["share_token"],
        "downloads": row["downloads"],
        "uploadedBy": row["uploaded_by"] if "uploaded_by" in keys and row["uploaded_by"] else "Admin",
        "createdAt": row["created_at"],
    }


# =========================================================
# PAGE ROUTES
# =========================================================
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/s/<token>")
def share_page(token):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM files WHERE share_token = ?", (token,)).fetchone()
    if not row:
        return render_template("share.html", file=None), 404
    return render_template("share.html", file=row_to_dict(row))


@app.route("/s/<token>/file")
def share_file_stream(token):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM files WHERE share_token = ?", (token,)).fetchone()
        if not row:
            abort(404)
        file_path = UPLOAD_DIR / row["stored_name"]
        if not file_path.exists():
            abort(404)

        as_download = request.args.get("download") == "1"
        if as_download:
            conn.execute("UPDATE files SET downloads = downloads + 1 WHERE id = ?", (row["id"],))
            conn.commit()

    return send_file(
        file_path,
        mimetype=row["mime_type"],
        as_attachment=as_download,
        download_name=row["original_name"],
        conditional=True,
    )


# =========================================================
# AUTH API
# =========================================================
@app.route("/api/me", methods=["GET"])
def api_me():
    u = get_current_user()
    if not u:
        return jsonify({"role": "guest", "name": "Guest", "is_admin": False, "can_upload": False})
    return jsonify({
        "role": u["role"],
        "name": u["name"],
        "is_admin": u["role"] == "admin",
        "can_upload": u["role"] in ("admin", "contributor"),
    })


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not hmac.compare_digest(password, ADMIN_PASSWORD):
        return jsonify({"error": "Invalid admin password."}), 401

    exp = int(time.time()) + (7 * 24 * 3600)
    resp = make_response(jsonify({"ok": True, "role": "admin", "name": "Owner (Admin)"}))
    return set_session_cookie(resp, {"role": "admin", "id": "admin", "exp": exp})


@app.route("/api/contributor-login", methods=["POST"])
def api_contributor_login():
    data = request.get_json(silent=True) or {}
    passcode = (data.get("passcode") or "").strip()
    if not passcode:
        return jsonify({"error": "Access code is required."}), 400

    p_hash = hash_passcode(passcode)
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, name, active FROM contributors WHERE passcode_hash = ?", (p_hash,)
        ).fetchone()

    if not row or row["active"] != 1:
        return jsonify({"error": "Invalid or disabled access code."}), 401

    exp = int(time.time()) + (7 * 24 * 3600)
    resp = make_response(jsonify({"ok": True, "role": "contributor", "name": row["name"]}))
    return set_session_cookie(resp, {"role": "contributor", "id": row["id"], "exp": exp})


@app.route("/api/logout", methods=["POST"])
def api_logout():
    resp = make_response(jsonify({"ok": True}))
    resp.delete_cookie("dit_session")
    return resp


# =========================================================
# ALLOWED UPLOADERS (CONTRIBUTORS) MANAGEMENT (Admin Only)
# =========================================================
@app.route("/api/contributors", methods=["GET"])
@admin_required
def api_list_contributors():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, name, active, created_at FROM contributors ORDER BY created_at DESC"
        ).fetchall()
    return jsonify([
        {"id": r["id"], "name": r["name"], "active": bool(r["active"]), "createdAt": r["created_at"]}
        for r in rows
    ])


@app.route("/api/contributors", methods=["POST"])
@admin_required
def api_add_contributor():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    passcode = (data.get("passcode") or "").strip()

    if not name or len(passcode) < 4:
        return jsonify({"error": "Provide a name and access code (min 4 characters)."}), 400

    cid = secrets.token_hex(6)
    p_hash = hash_passcode(passcode)
    now_ms = int(time.time() * 1000)

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO contributors (id, name, passcode_hash, active, created_at) VALUES (?, ?, ?, 1, ?)",
                (cid, name, p_hash, now_ms),
            )
            conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "That access code is already assigned to someone else."}), 409

    return jsonify({"ok": True, "id": cid, "name": name}), 201


@app.route("/api/contributors/<cid>", methods=["PATCH"])
@admin_required
def api_toggle_contributor(cid):
    data = request.get_json(silent=True) or {}
    active = 1 if data.get("active") else 0
    with get_db() as conn:
        cur = conn.execute("UPDATE contributors SET active = ? WHERE id = ?", (active, cid))
        conn.commit()
        if cur.rowcount == 0:
            return jsonify({"error": "Contributor not found."}), 404
    return jsonify({"ok": True, "active": bool(active)})


@app.route("/api/contributors/<cid>", methods=["DELETE"])
@admin_required
def api_delete_contributor(cid):
    with get_db() as conn:
        conn.execute("DELETE FROM contributors WHERE id = ?", (cid,))
        conn.commit()
    return jsonify({"ok": True})


# =========================================================
# FILES API
# =========================================================
@app.route("/api/files", methods=["GET"])
def api_list_files():
    admin = is_admin_request()
    with get_db() as conn:
        if admin:
            rows = conn.execute("SELECT * FROM files ORDER BY created_at DESC").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM files WHERE visibility = 'public' ORDER BY created_at DESC"
            ).fetchall()
    return jsonify([row_to_dict(r) for r in rows])


@app.route("/api/files", methods=["POST"])
@upload_required
def api_upload_files():
    user = get_current_user()
    uploaded = request.files.getlist("files")
    if not uploaded:
        return jsonify({"error": "No files received."}), 400

    semester = request.form.get("semester", "Y1S1").strip()
    if user["role"] != "admin" and semester == "INBOX":
        semester = "Y1S1"

    category = request.form.get("category", "notes").strip()
    module = request.form.get("module", "General").strip() or "General"
    description = request.form.get("description", "").strip()

    # Contributors always publish public notes; Admin can choose public or private
    if user["role"] == "admin":
        visibility = request.form.get("visibility", "public").strip()
        if visibility not in ("public", "private"):
            visibility = "public"
        uploaded_by = "Owner (Admin)"
    else:
        visibility = "public"
        uploaded_by = user["name"]

    saved_records = []
    now_ms = int(time.time() * 1000)

    with get_db() as conn:
        for f in uploaded:
            if not f or not f.filename:
                continue
            original_name = f.filename
            safe_name = secure_filename(original_name) or "document"
            file_id = f"{now_ms}_{secrets.token_hex(4)}"
            stored_name = f"{uuid.uuid4().hex}_{safe_name}"
            dest_path = UPLOAD_DIR / stored_name

            f.save(dest_path)
            size_bytes = dest_path.stat().st_size
            mime_type = f.mimetype or "application/octet-stream"
            share_token = secrets.token_urlsafe(8)

            conn.execute(
                """
                INSERT INTO files (
                    id, original_name, stored_name, size, mime_type,
                    semester, category, module, description,
                    visibility, share_token, downloads, uploaded_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    file_id, original_name, stored_name, size_bytes, mime_type,
                    semester, category, module, description,
                    visibility, share_token, uploaded_by, now_ms,
                ),
            )
            saved_records.append({
                "id": file_id,
                "name": original_name,
                "size": size_bytes,
                "type": mime_type,
                "semester": semester,
                "category": category,
                "module": module,
                "description": description,
                "visibility": visibility,
                "share_token": share_token,
                "downloads": 0,
                "uploadedBy": uploaded_by,
                "createdAt": now_ms,
            })
        conn.commit()

    return jsonify({"saved": saved_records}), 201


@app.route("/api/files/<file_id>", methods=["PATCH"])
@admin_required
def api_update_file(file_id):
    data = request.get_json(silent=True) or {}

    allowed_fields = {}
    if "visibility" in data and data["visibility"] in ("public", "private"):
        allowed_fields["visibility"] = data["visibility"]
    if "semester" in data and data["semester"]:
        allowed_fields["semester"] = str(data["semester"]).strip()
    if "category" in data and data["category"]:
        allowed_fields["category"] = str(data["category"]).strip()
    if "module" in data:
        allowed_fields["module"] = str(data["module"]).strip() or "General"
    if "description" in data:
        allowed_fields["description"] = str(data["description"]).strip()

    if not allowed_fields:
        return jsonify({"error": "No valid fields to update."}), 400

    set_clause = ", ".join(f"{k} = ?" for k in allowed_fields.keys())
    values = list(allowed_fields.values()) + [file_id]

    with get_db() as conn:
        cur = conn.execute(f"UPDATE files SET {set_clause} WHERE id = ?", values)
        conn.commit()
        if cur.rowcount == 0:
            return jsonify({"error": "File not found."}), 404
    return jsonify({"ok": True})


@app.route("/api/auto-upload", methods=["POST"])
def api_auto_upload():
    pwd = request.headers.get("X-Admin-Password", "")
    if not hmac.compare_digest(pwd, ADMIN_PASSWORD):
        return jsonify({"error": "Invalid admin password."}), 401

    raw_name = request.headers.get("X-Filename", "whatsapp_note")
    original_name = unquote(raw_name).strip() or "whatsapp_note"
    safe_name = secure_filename(original_name) or "document"

    semester = request.headers.get("X-Semester", "INBOX")
    category = request.headers.get("X-Category", "notes")
    module = request.headers.get("X-Module", "WhatsApp Inbox")
    visibility = request.headers.get("X-Visibility", "private")

    now_ms = int(time.time() * 1000)
    file_id = f"{now_ms}_{secrets.token_hex(4)}"
    stored_name = f"{uuid.uuid4().hex}_{safe_name}"
    dest_path = UPLOAD_DIR / stored_name

    total_size = 0
    with open(dest_path, "wb") as out:
        while True:
            chunk = request.stream.read(65536)
            if not chunk:
                break
            out.write(chunk)
            total_size += len(chunk)

    if total_size == 0:
        dest_path.unlink(missing_ok=True)
        return jsonify({"error": "Empty file."}), 400

    mime_type, _ = mimetypes.guess_type(original_name)
    mime_type = mime_type or "application/octet-stream"
    share_token = secrets.token_urlsafe(8)

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO files (
                id, original_name, stored_name, size, mime_type,
                semester, category, module, description,
                visibility, share_token, downloads, uploaded_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'WhatsApp Sync', ?)
            """,
            (
                file_id, original_name, stored_name, total_size, mime_type,
                semester, category, module, "Auto-uploaded from WhatsApp Inbox",
                visibility, share_token, now_ms,
            ),
        )
        conn.commit()

    return jsonify({"ok": True, "id": file_id, "name": original_name}), 201


@app.route("/api/files/<file_id>", methods=["DELETE"])
@admin_required
def api_delete_file(file_id):
    with get_db() as conn:
        row = conn.execute("SELECT stored_name FROM files WHERE id = ?", (file_id,)).fetchone()
        if not row:
            return jsonify({"error": "File not found."}), 404
        conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
        conn.commit()

    file_path = UPLOAD_DIR / row["stored_name"]
    if file_path.exists():
        file_path.unlink()

    return jsonify({"ok": True})


@app.route("/api/files/<file_id>/view")
def api_view_file(file_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        abort(404)
    if row["visibility"] != "public" and not is_admin_request():
        abort(403)

    file_path = UPLOAD_DIR / row["stored_name"]
    if not file_path.exists():
        abort(404)

    return send_file(
        file_path,
        mimetype=row["mime_type"],
        as_attachment=False,
        download_name=row["original_name"],
        conditional=True,
    )


@app.route("/api/files/<file_id>/download")
def api_download_file(file_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
        if not row:
            abort(404)
        if row["visibility"] != "public" and not is_admin_request():
            abort(403)
        conn.execute("UPDATE files SET downloads = downloads + 1 WHERE id = ?", (file_id,))
        conn.commit()

    file_path = UPLOAD_DIR / row["stored_name"]
    if not file_path.exists():
        abort(404)

    return send_file(
        file_path,
        mimetype=row["mime_type"],
        as_attachment=True,
        download_name=row["original_name"],
        conditional=True,
    )


# =========================================================
# STORAGE & LOGO API
# =========================================================
@app.route("/api/storage", methods=["GET"])
def api_storage():
    with get_db() as conn:
        total_archive = conn.execute("SELECT COALESCE(SUM(size), 0) AS total FROM files").fetchone()["total"]

    usage = shutil.disk_usage(STORAGE_DIR)
    return jsonify({
        "archive_bytes": total_archive,
        "disk_total": usage.total,
        "disk_free": usage.free,
        "disk_used": usage.used,
    })


@app.route("/api/logo", methods=["GET"])
def api_get_logo():
    with get_db() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = 'custom_logo'").fetchone()
    if not row or not row["value"]:
        return jsonify({"has_custom": False}), 404

    logo_path = LOGO_DIR / row["value"]
    if not logo_path.exists():
        return jsonify({"has_custom": False}), 404

    return send_file(logo_path)


@app.route("/api/logo", methods=["POST"])
@admin_required
def api_upload_logo():
    file = request.files.get("logo")
    if not file or not file.filename:
        return jsonify({"error": "No image provided."}), 400

    safe = secure_filename(file.filename) or "logo.png"
    stored = f"dit_logo_{int(time.time())}_{safe}"
    dest = LOGO_DIR / stored
    file.save(dest)

    with get_db() as conn:
        old = conn.execute("SELECT value FROM settings WHERE key = 'custom_logo'").fetchone()
        if old and old["value"]:
            old_path = LOGO_DIR / old["value"]
            if old_path.exists():
                old_path.unlink()
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('custom_logo', ?)", (stored,))
        conn.commit()

    return jsonify({"ok": True})


@app.route("/api/logo", methods=["DELETE"])
@admin_required
def api_reset_logo():
    with get_db() as conn:
        old = conn.execute("SELECT value FROM settings WHERE key = 'custom_logo'").fetchone()
        if old and old["value"]:
            old_path = LOGO_DIR / old["value"]
            if old_path.exists():
                old_path.unlink()
        conn.execute("DELETE FROM settings WHERE key = 'custom_logo'")
        conn.commit()
    return jsonify({"ok": True})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)