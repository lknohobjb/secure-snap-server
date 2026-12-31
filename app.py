import asyncio

# ФИКС ДЛЯ PYTHON 3.14
_loop = asyncio.new_event_loop()
asyncio.set_event_loop(_loop)

import io
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, Form, Header, HTTPException
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from telethon import TelegramClient
from telethon.sessions import StringSession

# ============================================================
#   ДАННЫЕ ИЗ ПЕРЕМЕННЫХ ОКРУЖЕНИЯ RENDER
# ============================================================
API_ID = int(os.environ["TG_API_ID"])
API_HASH = os.environ["TG_API_HASH"]
SESSION_STR = os.environ["TG_SESSION"]
API_TOKEN = os.environ["sk_live_xxxxxxxxxxxxxxxxxxxx"]  # <-- добавь в Render Environment

client = TelegramClient(StringSession(SESSION_STR), API_ID, API_HASH)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await client.connect()
    if not await client.is_user_authorized():
        raise RuntimeError("Сессия Telethon не авторизована — обнови TG_SESSION")
    me = await client.get_me()
    print(f"✅ Авторизован как {me.first_name} (@{me.username})")
    yield
    await client.disconnect()


app = FastAPI(lifespan=lifespan)

# CORS: только домен Vercel
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://secure-snap-moch.vercel.app"],
    allow_credentials=False,
    allow_methods=["POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.post("/api/upload")
async def upload_image(
    image: UploadFile = File(...),
    coords: str = Form(""),
    street: str = Form(""),
    points: str = Form("[]"),
    accuracy: str = Form(""),
    x_api_token: str = Header(None),
):
    # Проверка токена
    if x_api_token != API_TOKEN:
        raise HTTPException(status_code=403, detail="Forbidden")

    try:
        contents = await image.read()
        file_obj = io.BytesIO(contents)
        file_obj.name = "screenshot.png"

        # Только координаты (как ты просил)
        caption = coords.strip() if coords else ""

        await client.send_file("me", file_obj, caption=caption)

        file_obj.close()
        return JSONResponse({"ok": True})
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)


# Раздача статики (если когда-нибудь положишь public в репо)
BASE_DIR = Path(__file__).resolve().parent
candidates = [BASE_DIR.parent / "public", BASE_DIR / "public"]
PUBLIC_DIR = None
for c in candidates:
    print(f"🔍 Проверяю: {c} -> {'найдено' if c.exists() else 'нет'}")
    if c.exists():
        PUBLIC_DIR = c
        break

if PUBLIC_DIR:
    print(f"✅ Статика найдена: {PUBLIC_DIR}")
    app.mount("/", StaticFiles(directory=PUBLIC_DIR, html=True), name="static")
else:
    print("⚠️ Папка public не найдена. Статика не смонтирована.")


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
