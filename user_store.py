import os
import re
import json
import sqlite3
import datetime
from contextlib import contextmanager
import bcrypt
from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FERNET_KEY_FILE = os.path.join(BASE_DIR, ".fernet_key")

SECRET_CREDENTIAL_FIELDS = (
    "facebook_page_access_token",
    "meta_app_secret",
    "linkedin_client_secret",
    "linkedin_access_token",
    "openai_api_key",
)

NON_SECRET_CREDENTIAL_FIELDS = (
    "google_sheet_url",
    "telegram_chat_id",
    "meta_app_id",
    "facebook_page_id",
    "instagram_account_id",
    "linkedin_client_id",
    "linkedin_page_id",
    "openai_model",
    "openai_image_model",
    "openai_image_quality",
)

ALL_CREDENTIAL_FIELDS = SECRET_CREDENTIAL_FIELDS + NON_SECRET_CREDENTIAL_FIELDS


def get_db_path():
    custom = os.getenv("USER_DATA_DB_PATH", "").strip()
    return custom if custom else os.path.join(BASE_DIR, "user_settings.db")


def _get_fernet():
    env_key = os.getenv("FERNET_KEY", "").strip()
    if env_key:
        return Fernet(env_key.encode("utf-8"))
    if os.path.exists(FERNET_KEY_FILE):
        with open(FERNET_KEY_FILE, "r", encoding="utf-8") as f:
            key = f.read().strip()
            if key:
                return Fernet(key.encode("utf-8"))
    key = Fernet.generate_key().decode("utf-8")
    try:
        with open(FERNET_KEY_FILE, "w", encoding="utf-8") as f:
            f.write(key)
        try:
            os.chmod(FERNET_KEY_FILE, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    return Fernet(key.encode("utf-8"))


@contextmanager
def _connect():
    db_path = get_db_path()
    parent = os.path.dirname(db_path)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_user_store():
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS profile_credentials (
                profile_id TEXT PRIMARY KEY,
                encrypted_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS profile_rulebooks (
                profile_id TEXT PRIMARY KEY,
                rulebook_text TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_accounts (
                username TEXT PRIMARY KEY,
                profile_id TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                display_name TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS security_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                profile_id TEXT NOT NULL,
                actor_username TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _now_iso():
    return datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")


def log_security_audit(profile_id, actor_username, action, details):
    init_user_store()
    with _connect() as conn:
        conn.execute(
            "INSERT INTO security_audit_logs (timestamp, profile_id, actor_username, action, details) VALUES (?, ?, ?, ?, ?)",
            (_now_iso(), str(profile_id or ""), str(actor_username or "unknown"), str(action), str(details)[:500]),
        )
        conn.commit()


def get_security_audit_logs(profile_id=None, limit=30):
    init_user_store()
    with _connect() as conn:
        if profile_id:
            rows = conn.execute(
                "SELECT timestamp, profile_id, actor_username, action, details FROM security_audit_logs WHERE profile_id = ? ORDER BY id DESC LIMIT ?",
                (profile_id, int(limit)),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT timestamp, profile_id, actor_username, action, details FROM security_audit_logs ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]


def mask_secret(val):
    if not val or not isinstance(val, str):
        return ""
    s = val.strip()
    if not s:
        return ""
    if len(s) <= 6:
        return "••••••"
    return f"••••••{s[-4:]}"


def get_decrypted_credentials(profile_id):
    if not profile_id:
        return {}
    init_user_store()
    with _connect() as conn:
        row = conn.execute(
            "SELECT encrypted_json FROM profile_credentials WHERE profile_id = ?",
            (profile_id.lower(),),
        ).fetchone()
    if not row:
        return {}
    try:
        raw = _get_fernet().decrypt(row["encrypted_json"].encode("utf-8")).decode("utf-8")
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except (InvalidToken, Exception):
        return {}


def get_masked_credentials_view(profile_id, resolved_config=None):
    """
    Returns non-secret values plus write-only masked status for secrets.
    NEVER returns raw tokens or API keys.
    """
    stored = get_decrypted_credentials(profile_id)
    cfg = resolved_config or {}
    cfg_map = {
        "google_sheet_url": cfg.get("sheet_url", ""),
        "telegram_chat_id": cfg.get("telegram_chat_id", ""),
        "meta_app_id": cfg.get("app_id", ""),
        "meta_app_secret": cfg.get("app_secret", ""),
        "facebook_page_id": cfg.get("page_id", ""),
        "facebook_page_access_token": cfg.get("page_token", ""),
        "instagram_account_id": cfg.get("instagram_id", ""),
        "linkedin_client_id": cfg.get("linkedin_client_id", ""),
        "linkedin_client_secret": cfg.get("linkedin_client_secret", ""),
        "linkedin_access_token": cfg.get("linkedin_access_token", ""),
        "linkedin_page_id": cfg.get("linkedin_page_id", ""),
        "openai_api_key": cfg.get("openai_key", ""),
        "openai_model": cfg.get("openai_model", ""),
        "openai_image_model": cfg.get("openai_image_model", ""),
        "openai_image_quality": cfg.get("openai_image_quality", ""),
    }

    non_secrets = {}
    for k in NON_SECRET_CREDENTIAL_FIELDS:
        non_secrets[k] = stored.get(k) if k in stored else cfg_map.get(k, "")

    secrets_status = {}
    for k in SECRET_CREDENTIAL_FIELDS:
        val = stored.get(k) if k in stored else cfg_map.get(k, "")
        secrets_status[k] = {
            "configured": bool(val and str(val).strip()),
            "masked": mask_secret(str(val or "")),
            "source": "user_db" if (k in stored and stored[k]) else ("env" if cfg_map.get(k) else "none"),
        }

    return {"fields": non_secrets, "secrets": secrets_status}


def validate_credential_payload(payload, url_validator=None):
    """Sanitize and validate user-submitted credential fields."""
    if not isinstance(payload, dict):
        return {}, ["Invalid payload format."]

    cleaned = {}
    errors = []

    for k in ALL_CREDENTIAL_FIELDS:
        if k not in payload:
            continue
        raw_val = payload.get(k)
        if raw_val is None:
            continue
        val = re.sub(r"[\r\n\x00]+", "", str(raw_val)).strip()

        if k in SECRET_CREDENTIAL_FIELDS and not val:
            # Blank secret input means "keep existing", not overwrite
            continue

        if k == "google_sheet_url" and val:
            if not val.startswith("https://docs.google.com/spreadsheets/"):
                errors.append("Google Sheet URL must start with https://docs.google.com/spreadsheets/")
                continue
            if url_validator and not url_validator(val):
                errors.append("Google Sheet URL failed SSRF safety validation.")
                continue

        if k == "telegram_chat_id" and val:
            if not re.match(r"^[0-9,\-\s]{3,120}$", val):
                errors.append("Telegram Chat ID may only contain digits, commas, spaces, and '-'")
                continue

        if k in ("facebook_page_id", "instagram_account_id", "meta_app_id", "linkedin_page_id") and val:
            if not re.match(r"^[a-zA-Z0-9._-]{2,120}$", val):
                errors.append(f"Invalid format for {k}")
                continue

        if k == "openai_image_quality" and val:
            if val.lower() not in ("low", "medium", "high", "auto"):
                errors.append("Image quality must be low, medium, high, or auto.")
                continue
            val = val.lower()

        if len(val) > 2048:
            errors.append(f"{k} exceeds maximum length (2048 chars).")
            continue

        cleaned[k] = val

    return cleaned, errors


def save_encrypted_credentials(profile_id, updates, clear_fields=None, actor_username="user"):
    init_user_store()
    pid = profile_id.lower()
    existing = get_decrypted_credentials(pid)
    changed_keys = []

    for k in (clear_fields or []):
        if k in ALL_CREDENTIAL_FIELDS and k in existing:
            existing.pop(k, None)
            changed_keys.append(f"cleared:{k}")

    for k, v in (updates or {}).items():
        if k in ALL_CREDENTIAL_FIELDS:
            existing[k] = v
            changed_keys.append(k)

    token = _get_fernet().encrypt(json.dumps(existing).encode("utf-8")).decode("utf-8")
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO profile_credentials (profile_id, encrypted_json, updated_at, updated_by)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(profile_id) DO UPDATE SET
                encrypted_json = excluded.encrypted_json,
                updated_at = excluded.updated_at,
                updated_by = excluded.updated_by
            """,
            (pid, token, _now_iso(), str(actor_username or pid)),
        )
        conn.commit()

    if changed_keys:
        log_security_audit(pid, actor_username, "credentials_updated", ", ".join(changed_keys))
    return changed_keys


def get_profile_rulebook(profile_id):
    if not profile_id:
        return None
    init_user_store()
    with _connect() as conn:
        row = conn.execute(
            "SELECT rulebook_text FROM profile_rulebooks WHERE profile_id = ?",
            (profile_id.lower(),),
        ).fetchone()
    return row["rulebook_text"] if row else None


def save_profile_rulebook(profile_id, rulebook_text, actor_username="user"):
    init_user_store()
    pid = profile_id.lower()
    text = str(rulebook_text or "").strip()[:8000]
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO profile_rulebooks (profile_id, rulebook_text, updated_at, updated_by)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(profile_id) DO UPDATE SET
                rulebook_text = excluded.rulebook_text,
                updated_at = excluded.updated_at,
                updated_by = excluded.updated_by
            """,
            (pid, text, _now_iso(), str(actor_username or pid)),
        )
        conn.commit()
    log_security_audit(pid, actor_username, "rulebook_updated", f"length={len(text)}")


def create_user_account(username, password, profile_id, display_name="", role="user"):
    init_user_store()
    uname = re.sub(r"[^a-zA-Z0-9_.-]", "", str(username or "").strip().lower())
    pid = re.sub(r"[^a-zA-Z0-9_-]", "", str(profile_id or "").strip().lower())
    if not uname or len(uname) < 3:
        return False, "Username must be at least 3 characters (letters, digits, _, ., -)."
    if not pid or len(pid) < 2:
        return False, "Profile ID must be at least 2 characters."
    if not password or len(str(password)) < 8:
        return False, "Password must be at least 8 characters."

    pw_hash = bcrypt.hashpw(str(password).encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    with _connect() as conn:
        try:
            conn.execute(
                "INSERT INTO user_accounts (username, profile_id, password_hash, role, display_name, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (uname, pid, pw_hash, role, str(display_name or pid.capitalize()).strip(), _now_iso()),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            return False, "Username or Profile ID already exists."
    log_security_audit(pid, "admin", "user_created", f"username={uname}")
    return True, "User account created."


def verify_db_user_account(username, password):
    if not username or not password:
        return False, None, None, None
    init_user_store()
    uname = str(username).strip().lower()
    with _connect() as conn:
        row = conn.execute(
            "SELECT username, profile_id, password_hash, role FROM user_accounts WHERE username = ?",
            (uname,),
        ).fetchone()
    if not row:
        return False, None, None, None
    try:
        if bcrypt.checkpw(str(password).strip().encode("utf-8"), row["password_hash"].encode("utf-8")):
            return True, row["username"], row["role"], row["profile_id"]
    except Exception:
        pass
    return False, None, None, None


def list_db_profiles():
    init_user_store()
    with _connect() as conn:
        rows = conn.execute("SELECT profile_id, display_name FROM user_accounts ORDER BY profile_id").fetchall()
    return [{"id": r["profile_id"], "label": r["display_name"] or r["profile_id"].capitalize()} for r in rows]
