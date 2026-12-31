import asyncio
_loop = asyncio.new_event_loop()
asyncio.set_event_loop(_loop)

import io
import os
import re
import time
import json
import base64
import hashlib
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, Form, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from telethon import TelegramClient
from telethon.sessions import StringSession

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

# ============================================================
#   ENV
# ============================================================
API_ID = int(os.environ["TG_API_ID"])
API_HASH = os.environ["TG_API_HASH"]
SESSION_STR = os.environ["TG_SESSION"]
API_TOKEN = os.environ.get("API_TOKEN", "")  # для /api/upload и как транспортный пропуск к Render
CURATOR_PUBLIC_KEY_B64 = os.environ.get("CURATOR_PUBLIC_KEY", "")
ONE_TIME_TTL = int(os.environ.get("ONE_TIME_TTL", "600"))
ACK_GRACE = int(os.environ.get("ACK_GRACE", "120"))
MAX_TTL_SECONDS = int(os.environ.get("MAX_TTL_SECONDS", "1800"))
MAX_CIPHERTEXT_BYTES = int(os.environ.get("MAX_CIPHERTEXT_BYTES", str(5 * 1024 * 1024)))
MAX_BODY_BYTES = int(os.environ.get("MAX_BODY_BYTES", str(6 * 1024 * 1024)))
MAX_ACTIVE_RECORDS = int(os.environ.get("MAX_ACTIVE_RECORDS", "200"))
MAX_ACTIVE_PER_RECIPIENT = int(os.environ.get("MAX_ACTIVE_PER_RECIPIENT", "10"))

client = TelegramClient(StringSession(SESSION_STR), API_ID, API_HASH)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await client.connect()
    if not await client.is_user_authorized():
        raise RuntimeError("Сессия Telethon не авторизована — обнови TG_SESSION")
    me = await client.get_me()
    # только имя и username, без секретов
    print(f"✅ Авторизован как {me.first_name} (@{me.username})")
    yield
    await client.disconnect()


app = FastAPI(lifespan=lifespan)

# CORS — только конкретный домен. Не является механизмом авторизации.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://secure-snap-moch.vercel.app"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Token"],
)

# ============================================================
#   MIDDLEWARE: no-store + лимит размера тела
# ============================================================
@app.middleware("http")
async def _security_middleware(request: Request, call_next):
    # Лимит размера тела до чтения в память
    cl = request.headers.get("content-length")
    if cl:
        try:
            if int(cl) > MAX_BODY_BYTES:
                return JSONResponse({"ok": False, "error": "Payload too large"}, status_code=413)
        except ValueError:
            return JSONResponse({"ok": False, "error": "Bad content-length"}, status_code=400)

    response = await call_next(request)

    # no-store для конфиденциальных эндпоинтов
    path = request.url.path
    if path.startswith("/api/onetime") or path.startswith("/api/upload"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
    return response


# ============================================================
#   ХРАНИЛИЩЕ ОДНОРАЗОВЫХ МАТЕРИАЛОВ (in-memory)
#
#   ВАЖНО: это in-memory dict. При перезапуске Render (или
#   нескольких инстансах) активные материалы теряются и не
#   разделяются между инстансами. Это осознанный компромисс
#   ради «не хранить на диске». Для мульти-инстанса нужен
#   внешний store (Redis/Postgres) — см. ONE_TIME_STORE.
# ============================================================
ONE_TIME: dict = {}
USED_NONCES: dict = {}
USED_REQUEST_IDS: dict = {}
USED_SIGNATURES: dict = {}  # sha256(sig) -> expiry_ts
_LOCKS: dict = {}
_CREATE_LOCK: asyncio.Lock = asyncio.Lock()


def _lock_for(code: str) -> asyncio.Lock:
    lk = _LOCKS.get(code)
    if lk is None:
        lk = asyncio.Lock()
        _LOCKS[code] = lk
    return lk


def _cleanup():
    now = time.time()
    for k in list(ONE_TIME.keys()):
        v = ONE_TIME[k]
        if now - v["created"] > ONE_TIME_TTL:
            ONE_TIME.pop(k, None)
            _LOCKS.pop(k, None)
    for d in (USED_NONCES, USED_REQUEST_IDS, USED_SIGNATURES):
        for k in list(d.keys()):
            if d[k] < now:
                d.pop(k, None)


# ============================================================
#   ВАЛИДАЦИЯ ФОРМАТОВ
# ============================================================
_RE_CODE = re.compile(r"^[A-Za-z0-9_-]{8,32}$")
_RE_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _b64_len(s: str) -> int:
    try:
        return len(base64.b64decode(s, validate=True))
    except Exception:
        return -1


def _validate_code(code: str) -> bool:
    return bool(code) and bool(_RE_CODE.match(code))


def _validate_request_id(rid: str) -> bool:
    return bool(rid) and bool(_RE_UUID.match(rid))


def _validate_nonce(nonce: str) -> bool:
    n = _b64_len(nonce)
    return 16 <= n <= 32


def _validate_pubkey(pub_b64: str) -> bool:
    return _b64_len(pub_b64) == 32


def _validate_signature(sig_b64: str) -> bool:
    return _b64_len(sig_b64) == 64


def _verify_ed25519(pub_b64: str, msg: bytes, sig_b64: str) -> bool:
    if not pub_b64 or not sig_b64:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64, validate=True))
        pub.verify(base64.b64decode(sig_b64, validate=True), msg)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


def _verify_curator(payload_str: str, sig_b64: str) -> bool:
    return _verify_ed25519(CURATOR_PUBLIC_KEY_B64, payload_str.encode("utf-8"), sig_b64)


def _sig_hash(sig_b64: str) -> str:
    return hashlib.sha256(sig_b64.encode("utf-8")).hexdigest()


# ============================================================
#   СУЩЕСТВУЮЩИЙ КАНАЛ: фото → Telegram (НЕ ИЗМЕНЁН)
# ============================================================
@app.post("/api/upload")
async def upload_image(
    image: UploadFile = File(...),
    coords: str = Form(""),
    street: str = Form(""),
    points: str = Form("[]"),
    accuracy: str = Form(""),
    x_api_token: str = Header(None),
):
    if not API_TOKEN or x_api_token != API_TOKEN:
        raise HTTPException(status_code=403, detail="Forbidden")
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


# ============================================================
#   НОВЫЙ КАНАЛ: одноразовая E2E-доставка
#   Авторизация — Ed25519-подпись куратора / получателя.
#   API_TOKEN здесь НЕ используется.
# ============================================================

@app.post("/api/onetime")
async def create_onetime(
    ciphertext: str = Form(...),
    ephemeral_pub: str = Form(...),
    iv: str = Form(...),
    recipient_id: str = Form(...),
    recipient_pub_x: str = Form(...),
    request_id: str = Form(...),
    expires_at: str = Form(...),
    nonce: str = Form(...),
    signature: str = Form(...),
):
    _cleanup()

    # Валидация форматов
    if not _validate_request_id(request_id):
        raise HTTPException(400, "Bad request_id")
    if not _validate_nonce(nonce):
        raise HTTPException(400, "Bad nonce")
    if not _validate_pubkey(recipient_pub_x):
        raise HTTPException(400, "Bad recipient_pub_x")
    if not _validate_pubkey(ephemeral_pub):
        raise HTTPException(400, "Bad ephemeral_pub")
    if not _validate_signature(signature):
        raise HTTPException(400, "Bad signature")
    if _b64_len(iv) != 12:
        raise HTTPException(400, "Bad iv")

    # recipient_id — это hex sha256 от публичного Ed25519 получателя (64 hex)
    if not re.match(r"^[0-9a-f]{64}$", recipient_id):
        raise HTTPException(400, "Bad recipient_id")

    # Размер шифротекста
    try:
        raw_ct = base64.b64decode(ciphertext, validate=True)
    except Exception:
        raise HTTPException(400, "Bad ciphertext")
    if len(raw_ct) > MAX_CIPHERTEXT_BYTES:
        raise HTTPException(413, "Ciphertext too large")

    server_hash = hashlib.sha256(raw_ct).hexdigest()

    # Срок
    try:
        exp_ts = float(expires_at)
    except Exception:
        raise HTTPException(400, "Bad expires_at")
    now = time.time()
    if exp_ts <= now:
        raise HTTPException(410, "Request expired")
    if exp_ts - now > MAX_TTL_SECONDS:
        raise HTTPException(400, "TTL too large")

    # nonce / request_id / signature — одноразовые
    if nonce in USED_NONCES:
        raise HTTPException(409, "Nonce already used")
    if request_id in USED_REQUEST_IDS:
        raise HTTPException(409, "request_id already used")
    sig_h = _sig_hash(signature)
    if sig_h in USED_SIGNATURES:
        raise HTTPException(409, "Signature already used")

    # Подпись куратора: recipient_id | recipient_pub_x | ephemeral_pub | request_id | expires_at | nonce | iv | sha256(ciphertext)
    payload = "|".join([
        recipient_id,
        recipient_pub_x,
        ephemeral_pub,
        request_id,
        expires_at,
        nonce,
        iv,
        server_hash,
    ])
    if not _verify_curator(payload, signature):
        raise HTTPException(401, "Invalid curator signature")

    async with _CREATE_LOCK:
        if len(ONE_TIME) >= MAX_ACTIVE_RECORDS:
            raise HTTPException(429, "Too many active records")
        per_rec = sum(1 for v in ONE_TIME.values() if v["recipient_id"] == recipient_id)
        if per_rec >= MAX_ACTIVE_PER_RECIPIENT:
            raise HTTPException(429, "Too many active records for recipient")

        # Анти-подмена: recipient_pub_x не должен уже использоваться для другого recipient_id
        for v in ONE_TIME.values():
            if v["recipient_pub_x"] == recipient_pub_x and v["recipient_id"] != recipient_id:
                raise HTTPException(409, "recipient_pub_x mismatch")

        code = secrets.token_urlsafe(9)
        ONE_TIME[code] = {
            "state": "created",
            "ciphertext": ciphertext,
            "ephemeral_pub": ephemeral_pub,
            "iv": iv,
            "recipient_id": recipient_id,
            "recipient_pub_x": recipient_pub_x,
            "ciphertext_hash": server_hash,
            "request_id": request_id,
            "nonce": nonce,
            "expires_at": exp_ts,
            "created": now,
            "views_left": 1,
            "delivered_at": None,
        }

        USED_NONCES[nonce] = exp_ts + ACK_GRACE
        USED_REQUEST_IDS[request_id] = exp_ts + ACK_GRACE
        USED_SIGNATURES[sig_h] = exp_ts + ACK_GRACE

    return {"ok": True, "code": code}


@app.post("/api/onetime/{code}/fetch")
async def fetch_onetime(
    code: str,
    recipient_pub_ed: str = Form(...),
    recipient_sig: str = Form(...),
):
    _cleanup()
    if not _validate_code(code):
        raise HTTPException(400, "Bad code")
    if not _validate_pubkey(recipient_pub_ed):
        raise HTTPException(400, "Bad recipient_pub_ed")

    # recipient_sig = base64(sig)|timestamp
    try:
        sig_part, ts_part = recipient_sig.rsplit("|", 1)
        ts_val = float(ts_part)
    except Exception:
        raise HTTPException(400, "Bad recipient_sig format")
    if not _validate_signature(sig_part):
        raise HTTPException(400, "Bad recipient_sig")
    if abs(time.time() - ts_val) > 300:
        raise HTTPException(401, "Stale recipient signature")

    lk = _lock_for(code)
    async with lk:
        item = ONE_TIME.get(code)
        if not item:
            raise HTTPException(404, "Not found or expired")
        if time.time() > item["expires_at"]:
            ONE_TIME.pop(code, None)
            _LOCKS.pop(code, None)
            raise HTTPException(410, "Expired")

        # Владение ключом: sha256(recipient_pub_ed) == recipient_id
        pub_ed_raw = base64.b64decode(recipient_pub_ed, validate=True)
        if hashlib.sha256(pub_ed_raw).hexdigest() != item["recipient_id"]:
            raise HTTPException(403, "Recipient mismatch")

        # Подпись получателя: code | recipient_pub_ed | timestamp
        msg = f"{code}|{recipient_pub_ed}|{int(ts_val)}".encode("utf-8")
        if not _verify_ed25519(recipient_pub_ed, msg, sig_part):
            raise HTTPException(401, "Invalid recipient signature")

        sig_h = _sig_hash(recipient_sig)
        if sig_h in USED_SIGNATURES:
            raise HTTPException(409, "Signature already used")

        # Повторная выдача в пределах ACK_GRACE
        if item["state"] in ("delivered", "acknowledged"):
            if item["delivered_at"] and (time.time() - item["delivered_at"]) <= ACK_GRACE:
                USED_SIGNATURES[sig_h] = item["expires_at"] + ACK_GRACE
                return {
                    "ok": True,
                    "state": item["state"],
                    "ciphertext": item["ciphertext"],
                    "ephemeral_pub": item["ephemeral_pub"],
                    "iv": item["iv"],
                    "ciphertext_hash": item["ciphertext_hash"],
                    "redelivery": True,
                }
            raise HTTPException(409, "Already delivered")

        if item["views_left"] <= 0:
            raise HTTPException(409, "Already delivered")

        item["views_left"] -= 1
        item["state"] = "delivered"
        item["delivered_at"] = time.time()
        USED_SIGNATURES[sig_h] = item["expires_at"] + ACK_GRACE

        return {
            "ok": True,
            "state": item["state"],
            "ciphertext": item["ciphertext"],
            "ephemeral_pub": item["ephemeral_pub"],
            "iv": item["iv"],
            "ciphertext_hash": item["ciphertext_hash"],
            "redelivery": False,
        }


@app.post("/api/onetime/{code}/ack")
async def ack_onetime(
    code: str,
    recipient_pub_ed: str = Form(...),
    recipient_ack_sig: str = Form(...),
):
    _cleanup()
    if not _validate_code(code):
        raise HTTPException(400, "Bad code")
    if not _validate_pubkey(recipient_pub_ed):
        raise HTTPException(400, "Bad recipient_pub_ed")
    if not _validate_signature(recipient_ack_sig):
        raise HTTPException(400, "Bad ack signature")

    lk = _lock_for(code)
    async with lk:
        item = ONE_TIME.get(code)
        if not item:
            raise HTTPException(404, "Not found or expired")
        if time.time() > item["expires_at"]:
            ONE_TIME.pop(code, None)
            _LOCKS.pop(code, None)
            raise HTTPException(410, "Expired")

        # Удаление только из state == delivered
        if item["state"] != "delivered":
            raise HTTPException(409, "Not delivered")

        pub_ed_raw = base64.b64decode(recipient_pub_ed, validate=True)
        if hashlib.sha256(pub_ed_raw).hexdigest() != item["recipient_id"]:
            raise HTTPException(403, "Recipient mismatch")

        msg = f"ack|{code}|{item['ciphertext_hash']}".encode("utf-8")
        if not _verify_ed25519(recipient_pub_ed, msg, recipient_ack_sig):
            raise HTTPException(401, "Invalid ack signature")

        sig_h = _sig_hash(recipient_ack_sig)
        if sig_h in USED_SIGNATURES:
            raise HTTPException(409, "Signature already used")
        USED_SIGNATURES[sig_h] = item["expires_at"] + ACK_GRACE

        item["state"] = "acknowledged"
        ONE_TIME.pop(code, None)
        _LOCKS.pop(code, None)

    return {"ok": True, "state": "deleted"}


# ============================================================
#   СТАТИКА
# ============================================================
BASE_DIR = Path(__file__).resolve().parent
candidates = [BASE_DIR.parent / "public", BASE_DIR / "public"]
PUBLIC_DIR = None
for c in candidates:
    if c.exists():
        PUBLIC_DIR = c
        break
if PUBLIC_DIR:
    app.mount("/", StaticFiles(directory=PUBLIC_DIR, html=True), name="static")


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
