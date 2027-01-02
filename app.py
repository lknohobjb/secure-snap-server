import asyncio
_loop = asyncio.new_event_loop()
asyncio.set_event_loop(_loop)

import io, os, re, time, json, base64, hashlib, secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path

import asyncpg
from fastapi import FastAPI, UploadFile, File, Form, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from telethon import TelegramClient
from telethon.sessions import StringSession
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

API_ID = int(os.environ["TG_API_ID"])
API_HASH = os.environ["TG_API_HASH"]
SESSION_STR = os.environ["TG_SESSION"]
API_TOKEN = os.environ.get("API_TOKEN", "")
CURATOR_BOOTSTRAP_SECRET = os.environ.get("CURATOR_BOOTSTRAP_SECRET", "")
USER_PIN = os.environ.get("USER_PIN", "1234")
CURATOR_PIN = os.environ.get("CURATOR_PIN", "2003")
DATABASE_URL = os.environ["DATABASE_URL"]
SESSION_TTL = int(os.environ.get("SESSION_TTL", "86400"))
ONE_TIME_TTL = int(os.environ.get("ONE_TIME_TTL", "600"))
ACK_GRACE = int(os.environ.get("ACK_GRACE", "120"))
MAX_CIPHERTEXT_BYTES = int(os.environ.get("MAX_CIPHERTEXT_BYTES", str(5 * 1024 * 1024)))
MAX_BODY_BYTES = int(os.environ.get("MAX_BODY_BYTES", str(6 * 1024 * 1024)))
CALC_MAX_FAILS = int(os.environ.get("CALC_MAX_FAILS", "5"))
CALC_WINDOW_MIN = int(os.environ.get("CALC_WINDOW_MIN", "5"))
KEY_VERSION_DEFAULT = int(os.environ.get("KEY_VERSION_DEFAULT", "1"))

client = TelegramClient(StringSession(SESSION_STR), API_ID, API_HASH)
db_pool: asyncpg.Pool | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global db_pool
    db_pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=5)
    await _init_db()
    await client.connect()
    if not await client.is_user_authorized():
        raise RuntimeError("Сессия Telethon не авторизована — обнови TG_SESSION")
    me = await client.get_me()
    print(f"✅ Авторизован как {me.first_name} (@{me.username})")
    yield
    await client.disconnect()
    await db_pool.close()


async def _init_db():
    async with db_pool.acquire() as con:
        await con.execute("""
        CREATE TABLE IF NOT EXISTS users(
          id TEXT PRIMARY KEY,
          role TEXT NOT NULL,
          pub_ed TEXT NOT NULL,
          pub_x TEXT NOT NULL,
          key_version INT NOT NULL DEFAULT 1,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          revoked_at TIMESTAMPTZ NULL,
          last_seen TIMESTAMPTZ NULL
        );
        CREATE TABLE IF NOT EXISTS user_key_history(
          user_id TEXT NOT NULL,
          key_version INT NOT NULL,
          pub_ed TEXT NOT NULL,
          pub_x TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          revoked_at TIMESTAMPTZ NULL,
          PRIMARY KEY (user_id, key_version)
        );
        CREATE TABLE IF NOT EXISTS nonces(
          id TEXT PRIMARY KEY, user_id TEXT NULL, nonce TEXT NOT NULL,
          expires_at TIMESTAMPTZ NOT NULL, used BOOL NOT NULL DEFAULT FALSE
        );
        CREATE TABLE IF NOT EXISTS sessions(
          token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
          expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          ip_hash TEXT NULL
        );
        CREATE TABLE IF NOT EXISTS onetime(
          code TEXT PRIMARY KEY,
          state TEXT NOT NULL,
          ciphertext TEXT NOT NULL,
          ephemeral_pub TEXT NOT NULL,
          nonce_b64 TEXT NOT NULL,
          recipient_id TEXT NOT NULL,
          ciphertext_hash TEXT NOT NULL,
          request_id TEXT NOT NULL,
          aad TEXT NOT NULL DEFAULT '',
          key_version INT NOT NULL DEFAULT 1,
          expires_at TIMESTAMPTZ NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          delivered_at TIMESTAMPTZ NULL
        );
        ALTER TABLE onetime ADD COLUMN IF NOT EXISTS aad TEXT NOT NULL DEFAULT '';
        ALTER TABLE onetime ADD COLUMN IF NOT EXISTS key_version INT NOT NULL DEFAULT 1;
        ALTER TABLE onetime ADD COLUMN IF NOT EXISTS nonce_b64 TEXT NOT NULL DEFAULT '';
        CREATE TABLE IF NOT EXISTS used_nonces(nonce TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL);
        CREATE TABLE IF NOT EXISTS used_request_ids(request_id TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL);
        CREATE TABLE IF NOT EXISTS used_signatures(sig_hash TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL);
        CREATE TABLE IF NOT EXISTS login_attempts(
          id BIGSERIAL PRIMARY KEY,
          user_id TEXT NOT NULL, ip_hash TEXT NOT NULL,
          ts TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        CREATE INDEX IF NOT EXISTS idx_attempts_user_ip_ts ON login_attempts(user_id, ip_hash, ts);
        CREATE INDEX IF NOT EXISTS idx_onetime_recipient ON onetime(recipient_id);
        CREATE INDEX IF NOT EXISTS idx_onetime_expires ON onetime(expires_at);
        """)

        # === Автоочистка устаревших NOT NULL-колонок в onetime ===
        # Узнаём все колонки таблицы onetime и удаляем те, что не используются в INSERT.
        used_cols = {
            "code", "state", "ciphertext", "ephemeral_pub", "nonce_b64",
            "recipient_id", "ciphertext_hash", "request_id", "aad",
            "key_version", "expires_at", "created_at", "delivered_at",
        }
        rows = await con.fetch("""
            SELECT column_name
            FROM information_schema.columns
            WHERE table_name = 'onetime'
        """)
        for r in rows:
            col = r["column_name"]
            if col not in used_cols:
                try:
                    await con.execute(f'ALTER TABLE onetime DROP COLUMN IF EXISTS "{col}" CASCADE')
                    print(f"[init_db] dropped obsolete column onetime.{col}")
                except Exception as e:
                    print(f"[init_db] failed to drop onetime.{col}: {e!r}")


app = FastAPI(lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://secure-snap-moch.vercel.app"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-API-Token", "X-Bootstrap-Secret"],
)

_RE_CODE = re.compile(r"^[A-Za-z0-9_-]{8,32}$")
_RE_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_RE_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _b64_len(s: str) -> int:
    try:
        return len(base64.b64decode(s, validate=True))
    except Exception:
        return -1


def _sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _verify_ed25519(pub_b64: str, msg: bytes, sig_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64, validate=True))
        pub.verify(base64.b64decode(sig_b64, validate=True), msg)
        return True
    except Exception:
        return False


def _ip_hash(request: Request) -> str:
    ip = request.client.host if request.client else "unknown"
    return _sha256_hex(ip.encode())[:16]


def _now():
    return datetime.now(timezone.utc)


def _get_bearer(request: Request) -> str | None:
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


async def _active_session(request: Request, role: str) -> dict:
    token = _get_bearer(request)
    if not token:
        raise HTTPException(401, "Not authenticated")
    th = _sha256_hex(token.encode())
    async with db_pool.acquire() as con:
        row = await con.fetchrow("""
          SELECT s.user_id, s.expires_at, u.role, u.pub_ed, u.pub_x, u.key_version, u.revoked_at
          FROM sessions s JOIN users u ON u.id = s.user_id
          WHERE s.token_hash=$1
        """, th)
    if not row or row["expires_at"] < _now() or row["revoked_at"] is not None:
        raise HTTPException(401, "Not authenticated")
    if row["role"] != role:
        raise HTTPException(403, "Forbidden")
    return dict(row)


@app.middleware("http")
async def _sec_mw(request: Request, call_next):
    cl = request.headers.get("content-length")
    if cl:
        try:
            if int(cl) > MAX_BODY_BYTES:
                return JSONResponse({"ok": False, "error": "Payload too large"}, status_code=413)
        except ValueError:
            return JSONResponse({"ok": False, "error": "Bad content-length"}, status_code=400)
    resp = await call_next(request)
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        resp.headers["Pragma"] = "no-cache"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


@app.post("/api/calc/enter")
async def calc_enter(request: Request, pin: str = Form(...)):
    iph = _ip_hash(request)
    if USER_PIN and pin == USER_PIN:
        try:
            async with db_pool.acquire() as con:
                await con.execute("DELETE FROM login_attempts WHERE user_id='__calc__' AND ip_hash=$1", iph)
        except Exception:
            pass
        return {"ok": True, "role": "user"}
    if CURATOR_PIN and pin == CURATOR_PIN:
        try:
            async with db_pool.acquire() as con:
                await con.execute("DELETE FROM login_attempts WHERE user_id='__calc__' AND ip_hash=$1", iph)
        except Exception:
            pass
        return {"ok": True, "role": "curator"}
    async with db_pool.acquire() as con:
        await con.execute(
            "DELETE FROM login_attempts WHERE user_id='__calc__' AND ts < now() - make_interval(mins => $1)",
            CALC_WINDOW_MIN
        )
        fails = await con.fetchval(
            """SELECT COUNT(*) FROM login_attempts
               WHERE user_id='__calc__' AND ip_hash=$1
                 AND ts > now() - make_interval(mins => $2)""",
            iph, CALC_WINDOW_MIN
        )
        if fails and fails >= CALC_MAX_FAILS:
            raise HTTPException(429, "Too many attempts")
        await con.execute("INSERT INTO login_attempts(user_id, ip_hash) VALUES('__calc__',$1)", iph)
    raise HTTPException(403, "Forbidden")


@app.post("/api/bootstrap/curator")
async def bootstrap_curator(pub_ed: str = Form(...), pub_x: str = Form(...), device_label: str = Form(""), x_bootstrap_secret: str = Header(None)):
    if not CURATOR_BOOTSTRAP_SECRET or x_bootstrap_secret != CURATOR_BOOTSTRAP_SECRET:
        raise HTTPException(403, "Forbidden")
    if _b64_len(pub_ed) != 32 or _b64_len(pub_x) != 32:
        raise HTTPException(400, "Bad public key")
    curator_id = _sha256_hex(base64.b64decode(pub_ed))
    async with db_pool.acquire() as con:
        try:
            await con.execute("INSERT INTO users(id, role, pub_ed, pub_x, key_version) VALUES($1,'curator',$2,$3,1)", curator_id, pub_ed, pub_x)
        except asyncpg.UniqueViolationError:
            pass
        await con.execute(
            "INSERT INTO user_key_history(user_id, key_version, pub_ed, pub_x) VALUES($1,1,$2,$3) ON CONFLICT DO NOTHING",
            curator_id, pub_ed, pub_x
        )
    return {"ok": True, "user_id": curator_id, "role": "curator"}


@app.post("/api/users/register")
async def register_user(pub_ed: str = Form(...), pub_x: str = Form(...)):
    if _b64_len(pub_ed) != 32 or _b64_len(pub_x) != 32:
        raise HTTPException(400, "Bad public key")
    user_id = _sha256_hex(base64.b64decode(pub_ed))
    async with db_pool.acquire() as con:
        conflict = await con.fetchval("SELECT id FROM users WHERE pub_x=$1 AND id<>$2", pub_x, user_id)
        if conflict:
            raise HTTPException(409, "pub_x already used by another user")
        await con.execute("""
            INSERT INTO users(id, role, pub_ed, pub_x, key_version)
            VALUES($1,'user',$2,$3,1)
            ON CONFLICT (id) DO UPDATE
              SET pub_x = EXCLUDED.pub_x, pub_ed = EXCLUDED.pub_ed
              WHERE users.role = 'user' AND users.revoked_at IS NULL
        """, user_id, pub_ed, pub_x)
        await con.execute(
            "INSERT INTO user_key_history(user_id, key_version, pub_ed, pub_x) VALUES($1,1,$2,$3) ON CONFLICT DO NOTHING",
            user_id, pub_ed, pub_x
        )
    return {"ok": True, "user_id": user_id, "role": "user"}


@app.post("/api/users/rotate")
async def rotate_user_keys(request: Request, pub_ed: str = Form(...), pub_x: str = Form(...)):
    token = _get_bearer(request)
    if not token:
        raise HTTPException(401, "Not authenticated")
    if _b64_len(pub_ed) != 32 or _b64_len(pub_x) != 32:
        raise HTTPException(400, "Bad public key")
    new_id = _sha256_hex(base64.b64decode(pub_ed))
    th = _sha256_hex(token.encode())
    async with db_pool.acquire() as con:
        s = await con.fetchrow("SELECT user_id, expires_at FROM sessions WHERE token_hash=$1", th)
        if not s or s["expires_at"] < _now():
            raise HTTPException(401, "Not authenticated")
        old_id = s["user_id"]
        old = await con.fetchrow("SELECT key_version, role FROM users WHERE id=$1", old_id)
        if not old:
            raise HTTPException(404, "User not found")
        new_version = int(old["key_version"]) + 1
        conflict = await con.fetchval("SELECT id FROM users WHERE pub_x=$1 AND id<>$2", pub_x, new_id)
        if conflict:
            raise HTTPException(409, "pub_x already used")
        await con.execute("UPDATE users SET revoked_at=now() WHERE id=$1", old_id)
        await con.execute("INSERT INTO users(id, role, pub_ed, pub_x, key_version) VALUES($1,$2,$3,$4,$5)", new_id, old["role"], pub_ed, pub_x, new_version)
        await con.execute("INSERT INTO user_key_history(user_id, key_version, pub_ed, pub_x) VALUES($1,$2,$3,$4)", new_id, new_version, pub_ed, pub_x)
        await con.execute("DELETE FROM sessions WHERE user_id=$1", old_id)
    return {"ok": True, "user_id": new_id, "key_version": new_version}


@app.post("/api/auth/nonce")
async def auth_nonce(request: Request):
    iph = _ip_hash(request)
    async with db_pool.acquire() as con:
        cnt = await con.fetchval("SELECT COUNT(*) FROM login_attempts WHERE ip_hash=$1 AND ts > now() - interval '1 minute'", iph)
        if cnt and cnt > 60:
            raise HTTPException(429, "Too many requests")
        nonce_id = secrets.token_urlsafe(12)
        nonce_b64 = base64.b64encode(secrets.token_bytes(32)).decode()
        exp = _now() + timedelta(seconds=60)
        await con.execute("INSERT INTO nonces(id, nonce, expires_at) VALUES($1,$2,$3)", nonce_id, nonce_b64, exp)
    return {"ok": True, "nonce_id": nonce_id, "nonce": nonce_b64}


@app.post("/api/auth/login")
async def auth_login(request: Request, nonce_id: str = Form(...), user_id: str = Form(...), signature: str = Form(...)):
    iph = _ip_hash(request)
    async with db_pool.acquire() as con:
        fails = await con.fetchval("SELECT COUNT(*) FROM login_attempts WHERE user_id=$1 AND ip_hash=$2 AND ts > now() - interval '5 minutes'", user_id, iph)
        if fails and fails >= 10:
            raise HTTPException(429, "Too many attempts")
        nonce_row = await con.fetchrow("SELECT nonce, expires_at, used FROM nonces WHERE id=$1", nonce_id)
        if not nonce_row or nonce_row["used"] or nonce_row["expires_at"] < _now():
            raise HTTPException(401, "Invalid nonce")
        user = await con.fetchrow("SELECT id, role, pub_ed, revoked_at FROM users WHERE id=$1", user_id)
        if not user or user["revoked_at"] is not None:
            raise HTTPException(401, "Invalid user")
        try:
            nonce_bytes = base64.b64decode(nonce_row["nonce"], validate=True)
        except Exception:
            raise HTTPException(500, "Server nonce error")
        if not _verify_ed25519(user["pub_ed"], nonce_bytes, signature):
            await con.execute("INSERT INTO login_attempts(user_id, ip_hash) VALUES($1,$2)", user_id, iph)
            raise HTTPException(401, "Bad signature")
        await con.execute("UPDATE nonces SET used=TRUE WHERE id=$1", nonce_id)
        token = secrets.token_urlsafe(32)
        token_hash = _sha256_hex(token.encode())
        exp = _now() + timedelta(seconds=SESSION_TTL)
        await con.execute("INSERT INTO sessions(token_hash, user_id, expires_at, ip_hash) VALUES($1,$2,$3,$4)", token_hash, user_id, exp, iph)
    return {"ok": True, "token": token, "user_id": user_id, "role": user["role"]}


@app.post("/api/auth/logout")
async def auth_logout(request: Request):
    token = _get_bearer(request)
    if token:
        th = _sha256_hex(token.encode())
        async with db_pool.acquire() as con:
            await con.execute("DELETE FROM sessions WHERE token_hash=$1", th)
    return {"ok": True}


@app.get("/api/me")
async def me(request: Request):
    token = _get_bearer(request)
    if not token:
        raise HTTPException(401, "Not authenticated")
    th = _sha256_hex(token.encode())
    async with db_pool.acquire() as con:
        row = await con.fetchrow("""
          SELECT s.user_id, s.expires_at, u.role, u.pub_ed, u.pub_x, u.key_version, u.revoked_at
          FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash=$1
        """, th)
    if not row or row["expires_at"] < _now() or row["revoked_at"] is not None:
        raise HTTPException(401, "Not authenticated")
    return {"ok": True, "user_id": row["user_id"], "role": row["role"], "pub_ed": row["pub_ed"], "pub_x": row["pub_x"], "key_version": row["key_version"]}


@app.get("/api/users")
async def list_users(request: Request):
    token = _get_bearer(request)
    if not token:
        raise HTTPException(401, "Not authenticated")
    th = _sha256_hex(token.encode())
    async with db_pool.acquire() as con:
        s = await con.fetchrow("SELECT user_id, expires_at FROM sessions WHERE token_hash=$1", th)
        if not s or s["expires_at"] < _now():
            raise HTTPException(401, "Not authenticated")
        u = await con.fetchrow("SELECT role, revoked_at FROM users WHERE id=$1", s["user_id"])
        if not u or u["role"] != "curator" or u["revoked_at"] is not None:
            raise HTTPException(403, "Forbidden")
        rows = await con.fetch("""
          SELECT id, pub_ed, pub_x, key_version, created_at, last_seen, revoked_at
          FROM users WHERE role='user' ORDER BY created_at DESC LIMIT 500
        """)
    return {"ok": True, "users": [dict(r) for r in rows]}


@app.get("/api/users/lookup")
async def lookup_user(request: Request, id: str):
    token = _get_bearer(request)
    if not token:
        raise HTTPException(401, "Not authenticated")
    if not _RE_HEX64.match(id):
        raise HTTPException(400, "Bad id format")
    th = _sha256_hex(token.encode())
    async with db_pool.acquire() as con:
        s = await con.fetchrow("SELECT user_id, expires_at FROM sessions WHERE token_hash=$1", th)
        if not s or s["expires_at"] < _now():
            raise HTTPException(401, "Not authenticated")
        u = await con.fetchrow("SELECT role, revoked_at FROM users WHERE id=$1", s["user_id"])
        if not u or u["role"] != "curator" or u["revoked_at"] is not None:
            raise HTTPException(403, "Forbidden")
        row = await con.fetchrow(
            "SELECT id, pub_x, key_version, created_at, last_seen FROM users WHERE id=$1 AND role='user' AND revoked_at IS NULL",
            id
        )
    if not row:
        raise HTTPException(404, "User not found")
    return {"ok": True, "user": dict(row)}


@app.post("/api/upload")
async def upload_image(request: Request, image: UploadFile = File(...), coords: str = Form(""), street: str = Form(""), points: str = Form("[]"), accuracy: str = Form(""), x_api_token: str = Header(None)):
    if not API_TOKEN or x_api_token != API_TOKEN:
        raise HTTPException(403, "Forbidden")
    try:
        contents = await image.read()
        file_obj = io.BytesIO(contents)
        file_obj.name = "screenshot.png"
        caption = coords.strip() if coords else ""
        await client.send_file("me", file_obj, caption=caption)
        file_obj.close()
        return JSONResponse({"ok": True})
    except Exception:
        return JSONResponse({"ok": False, "error": "Upload failed"}, status_code=500)


@app.post("/api/onetime")
async def create_onetime(
    request: Request,
    ciphertext: str = Form(...),
    ephemeral_pub: str = Form(...),
    nonce: str = Form(...),
    recipient_id: str = Form(...),
    recipient_pub_x: str = Form(...),
    request_id: str = Form(...),
    expires_at: str = Form(...),
    aad: str = Form(""),
    key_version: int = Form(1),
    signature: str = Form(...),
):
    try:
        s = await _active_session(request, "curator")
        if not _RE_UUID.match(request_id):
            raise HTTPException(400, "Bad request_id")
        if _b64_len(nonce) != 24:
            raise HTTPException(400, "Bad nonce length")
        if _b64_len(recipient_pub_x) != 32 or _b64_len(ephemeral_pub) != 32:
            raise HTTPException(400, "Bad pubkey")
        if _b64_len(signature) != 64:
            raise HTTPException(400, "Bad signature length")
        if not _RE_HEX64.match(recipient_id):
            raise HTTPException(400, "Bad recipient_id")
        try:
            raw_ct = base64.b64decode(ciphertext, validate=True)
        except Exception:
            raise HTTPException(400, "Bad ciphertext base64")
        if len(raw_ct) > MAX_CIPHERTEXT_BYTES:
            raise HTTPException(413, "Ciphertext too large")
        server_hash = _sha256_hex(raw_ct)
        try:
            exp_ts = float(expires_at)
        except Exception:
            raise HTTPException(400, "Bad expires_at")
        exp_dt = datetime.fromtimestamp(exp_ts, tz=timezone.utc)
        if exp_dt <= _now():
            raise HTTPException(410, "Request expired")

        aad_val = aad if isinstance(aad, str) else ""
        nonce_val = nonce if isinstance(nonce, str) else ""
        ephemeral_val = ephemeral_pub if isinstance(ephemeral_pub, str) else ""
        ciphertext_val = ciphertext if isinstance(ciphertext, str) else ""
        recipient_id_val = recipient_id if isinstance(recipient_id, str) else ""
        recipient_pub_x_val = recipient_pub_x if isinstance(recipient_pub_x, str) else ""
        request_id_val = request_id if isinstance(request_id, str) else ""
        if not nonce_val or not ephemeral_val or not ciphertext_val or not recipient_id_val:
            raise HTTPException(400, "Empty required field")

        async with db_pool.acquire() as con:
            rec = await con.fetchrow("SELECT pub_x, key_version FROM users WHERE id=$1 AND role='user' AND revoked_at IS NULL", recipient_id_val)
        if not rec or rec["pub_x"] != recipient_pub_x_val:
            raise HTTPException(403, "recipient_pub_x mismatch")
        if int(rec["key_version"]) != int(key_version):
            raise HTTPException(409, "key_version mismatch")

        payload = "|".join([recipient_id_val, recipient_pub_x_val, ephemeral_val, request_id_val, expires_at, nonce_val, aad_val, server_hash])
        async with db_pool.acquire() as con:
            cur = await con.fetchrow("SELECT pub_ed FROM users WHERE id=$1 AND role='curator' AND revoked_at IS NULL", s["user_id"])
        if not cur:
            raise HTTPException(401, "Curator not found")
        if not _verify_ed25519(cur["pub_ed"], payload.encode(), signature):
            raise HTTPException(401, "Invalid curator signature")

        kv = int(key_version) if key_version else 1
        async with db_pool.acquire() as con:
            try:
                await con.execute("INSERT INTO used_nonces(nonce, expires_at) VALUES($1,$2)", nonce_val, exp_dt)
                await con.execute("INSERT INTO used_request_ids(request_id, expires_at) VALUES($1,$2)", request_id_val, exp_dt)
            except asyncpg.UniqueViolationError:
                raise HTTPException(409, "Replay detected")
            active = await con.fetchval("SELECT COUNT(*) FROM onetime WHERE expires_at > now()")
            if active >= 1000:
                raise HTTPException(429, "Too many active")
            rec_cnt = await con.fetchval("SELECT COUNT(*) FROM onetime WHERE recipient_id=$1 AND expires_at > now()", recipient_id_val)
            if rec_cnt >= 20:
                raise HTTPException(429, "Too many for recipient")
            code = secrets.token_urlsafe(9)
            await con.execute("""
              INSERT INTO onetime(code, state, ciphertext, ephemeral_pub, nonce_b64, recipient_id,
                ciphertext_hash, request_id, aad, key_version, expires_at)
              VALUES($1,'created',$2,$3,$4,$5,$6,$7,$8,$9,$10)
            """, code, ciphertext_val, ephemeral_val, nonce_val, recipient_id_val, server_hash, request_id_val, aad_val, kv, exp_dt)
        return {"ok": True, "code": code}
    except HTTPException:
        raise
    except asyncpg.NotNullViolationError as e:
        print("create_onetime NotNullViolationError:", repr(e))
        raise HTTPException(400, f"Bad request: {type(e).__name__}: {str(e)[:200]}")
    except Exception as e:
        print("create_onetime error:", repr(e))
        raise HTTPException(400, f"Bad request: {type(e).__name__}: {str(e)[:200]}")


@app.post("/api/onetime/{code}/fetch")
async def fetch_onetime(request: Request, code: str, recipient_pub_ed: str = Form(...), recipient_sig: str = Form(...)):
    s = await _active_session(request, "user")
    if not _RE_CODE.match(code) or _b64_len(recipient_pub_ed) != 32:
        raise HTTPException(400, "Bad input")
    try:
        sig_part, ts_part = recipient_sig.rsplit("|", 1)
        ts_val = float(ts_part)
    except Exception:
        raise HTTPException(400, "Bad sig format")
    if abs(time.time() - ts_val) > 300:
        raise HTTPException(401, "Stale signature")
    msg = f"{code}|{recipient_pub_ed}|{int(ts_val)}".encode()
    if not _verify_ed25519(recipient_pub_ed, msg, sig_part):
        raise HTTPException(401, "Bad recipient signature")
    async with db_pool.acquire() as con:
        row = await con.fetchrow("SELECT * FROM onetime WHERE code=$1", code)
        if not row or row["expires_at"] < _now():
            raise HTTPException(404, "Not found or expired")
        if row["recipient_id"] != s["user_id"] or hashlib.sha256(base64.b64decode(recipient_pub_ed)).hexdigest() != row["recipient_id"]:
            raise HTTPException(403, "Recipient mismatch")
        sig_h = _sha256_hex(recipient_sig.encode())
        try:
            await con.execute("INSERT INTO used_signatures(sig_hash, expires_at) VALUES($1,$2)", sig_h, row["expires_at"])
        except asyncpg.UniqueViolationError:
            raise HTTPException(409, "Replay detected")
        if row["state"] in ("delivered", "acknowledged"):
            if row["delivered_at"] and (_now() - row["delivered_at"]).total_seconds() <= ACK_GRACE:
                return {"ok": True, "state": row["state"], "ciphertext": row["ciphertext"], "ephemeral_pub": row["ephemeral_pub"], "nonce": row["nonce_b64"], "aad": row["aad"], "key_version": row["key_version"], "ciphertext_hash": row["ciphertext_hash"], "redelivery": True}
            raise HTTPException(409, "Already delivered")
        await con.execute("UPDATE onetime SET state='delivered', delivered_at=now() WHERE code=$1 AND state='created'", code)
        return {"ok": True, "state": "delivered", "ciphertext": row["ciphertext"], "ephemeral_pub": row["ephemeral_pub"], "nonce": row["nonce_b64"], "aad": row["aad"], "key_version": row["key_version"], "ciphertext_hash": row["ciphertext_hash"], "redelivery": False}


@app.post("/api/onetime/{code}/ack")
async def ack_onetime(request: Request, code: str, recipient_pub_ed: str = Form(...), recipient_ack_sig: str = Form(...)):
    s = await _active_session(request, "user")
    if not _RE_CODE.match(code) or _b64_len(recipient_pub_ed) != 32 or _b64_len(recipient_ack_sig) != 64:
        raise HTTPException(400, "Bad input")
    async with db_pool.acquire() as con:
        row = await con.fetchrow("SELECT * FROM onetime WHERE code=$1", code)
        if not row or row["expires_at"] < _now():
            raise HTTPException(404, "Not found or expired")
        if row["recipient_id"] != s["user_id"]:
            raise HTTPException(403, "Recipient mismatch")
        if row["state"] != "delivered":
            raise HTTPException(409, "Not delivered")
        msg = f"ack|{code}|{row['ciphertext_hash']}".encode()
        if not _verify_ed25519(recipient_pub_ed, msg, recipient_ack_sig):
            raise HTTPException(401, "Bad ack signature")
        sig_h = _sha256_hex(recipient_ack_sig.encode())
        try:
            await con.execute("INSERT INTO used_signatures(sig_hash, expires_at) VALUES($1,$2)", sig_h, row["expires_at"])
        except asyncpg.UniqueViolationError:
            raise HTTPException(409, "Replay detected")
        await con.execute("DELETE FROM onetime WHERE code=$1", code)
    return {"ok": True, "state": "deleted"}


BASE_DIR = Path(__file__).resolve().parent
for c in [BASE_DIR.parent / "public", BASE_DIR / "public"]:
    if c.exists():
        app.mount("/", StaticFiles(directory=c, html=True), name="static")
        break

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
