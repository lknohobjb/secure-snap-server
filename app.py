import asyncio
import os
import io
from contextlib import asynccontextmanager
from fastapi import FastAPI, UploadFile, File, Form
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from telethon import TelegramClient
from telethon.sessions import StringSession

# ФИКС ДЛЯ PYTHON 3.14
_loop = asyncio.new_event_loop()
asyncio.set_event_loop(_loop)

# ============================================================
#   БЕРЕМ ДАННЫЕ ИЗ ПЕРЕМЕННЫХ ОКРУЖЕНИЯ RENDER
# ============================================================
API_ID = int(os.environ.get("TG_API_ID", 0))
API_HASH = os.environ.get("TG_API_HASH", "")
SESSION_NAME = os.environ.get("TG_SESSION", "")

# Создаем клиент через StringSession
client = TelegramClient(StringSession(SESSION_NAME), API_ID, API_HASH)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Код при запуске
    await client.start()
    me = await client.get_me()
    print(f"✅ Авторизован как {me.first_name} (@{me.username})")
    yield
    # Код при остановке
    await client.disconnect()

app = FastAPI(lifespan=lifespan)

# ============================================================
# НАСТРОЙКА CORS (Чтобы Vercel мог отправлять запросы)
# ============================================================
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # Разрешаем всем сайтам (для теста)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# ============================================================

@app.post("/api/upload")
async def upload_image(
    image: UploadFile = File(...),
    coords: str = Form(""),
    note: str = Form(""),
):
    try:
        contents = await image.read()
        file_obj = io.BytesIO(contents)
        file_obj.name = "screenshot.png"

        parts = []
        # 2. Точные координаты
        if coords:
            parts.append(coords)
        if note:
            parts.append(f"📝 {note}")
        caption = "\n".join(parts) if parts else "Скриншот"

        await client.send_file("me", file_obj, caption=caption)

        contents = None
        file_obj.close()

        return JSONResponse({"ok": True})
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)

if __name__ == "__main__":
    import uvicorn
    # Render сам подставит нужный порт
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
