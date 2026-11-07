import asyncio
import os
import io
from contextlib import asynccontextmanager
from fastapi import FastAPI, UploadFile, File, Form
from fastapi.responses import JSONResponse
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
        if coords:
            parts.append(f"📍 {coords}")
        if note:
            parts.append(f"📝 {note}")
        caption = "\n".join(parts) if parts else "Скриншот"

        await client.send_file("me", file_obj, caption=caption)

        contents = None
        file_obj.close()

        return JSONResponse({"ok": True})
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)

# Мы убрали app.mount (раздачу папки public), так как фронтенд теперь на Vercel

if __name__ == "__main__":
    import uvicorn
    # Render сам подставит нужный порт в переменную PORT
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
