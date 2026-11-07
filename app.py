import asyncio

# ФИКС ДЛЯ PYTHON 3.14
_loop = asyncio.new_event_loop()
asyncio.set_event_loop(_loop)

import io
from contextlib import asynccontextmanager
from fastapi import FastAPI, UploadFile, File, Form
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from telethon import TelegramClient

# ============================================================
#   ВПИШИТЕ СВОИ ДАННЫЕ ЗДЕСЬ
# ============================================================
API_ID = 32581696                               # <-- замените на свой api_id (число)
API_HASH = "bb162d13e0ea29cfebcabaee176227e9"  # <-- замените на свой api_hash
# ============================================================

SESSION_NAME = "my_session1"

# Создаем клиент
client = TelegramClient(SESSION_NAME, API_ID, API_HASH)

# Современная замена для @app.on_event("startup")
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Код, который выполняется при запуске сервера
    await client.start()
    me = await client.get_me()
    print(f"✅ Авторизован как {me.first_name} (@{me.username})")
    yield
    # Код, который выполняется при выключении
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

# Раздача фронтенда
#app.mount("/", StaticFiles(directory="../public", html=True), name="static")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
