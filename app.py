import asyncio

# ФИКС ДЛЯ PYTHON 3.14
_loop = asyncio.new_event_loop()
asyncio.set_event_loop(_loop)

import io
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, Form
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from telethon import TelegramClient
from telethon.sessions import StringSession

# ============================================================
#   ДАННЫЕ БЕРУТСЯ ИЗ ПЕРЕМЕННЫХ ОКРУЖЕНИЯ RENDER
# ============================================================
API_ID = int(os.environ["TG_API_ID"])
API_HASH = os.environ["TG_API_HASH"]
SESSION_STR = os.environ["TG_SESSION"]

# StringSession — не зависит от файловой системы
client = TelegramClient(StringSession(SESSION_STR), API_ID, API_HASH)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # ВАЖНО: connect(), а не start() — start() спрашивает телефон в консоли
    await client.connect()
    if not await client.is_user_authorized():
        raise RuntimeError("Сессия Telethon не авторизована — обнови TG_SESSION")
    me = await client.get_me()
    print(f"✅ Авторизован как {me.first_name} (@{me.username})")
    yield
    await client.disconnect()


app = FastAPI(lifespan=lifespan)


@app.post("/api/upload")
async def upload_image(
    image: UploadFile = File(...),
    coords: str = Form(""),
    street: str = Form(""),
    points: str = Form("[]"),
):
    try:
        contents = await image.read()
        file_obj = io.BytesIO(contents)
        file_obj.name = "screenshot.png"

        try:
            point_list = json.loads(points) if points else []
        except Exception:
            point_list = []

        parts = []

        if point_list:
            parts.append("📌 Метки на фото:")
            for i, p in enumerate(point_list, 1):
                parts.append(f"   {i}. {p}")

        if coords:
            parts.append(coords)

        if street:
            parts.append(f"🏠 {street}")

        caption = "\n".join(parts) if parts else "Скриншот"

        await client.send_file("me", file_obj, caption=caption)

        file_obj.close()
        return JSONResponse({"ok": True})
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)


# ------------------------------------------------------------
# Раздача фронтенда: ищем public в нескольких местах.
# Если папки нет — не падаем, просто пишем в лог.
# ------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent

candidates = [
    BASE_DIR.parent / "public",   # /opt/render/project/public
    BASE_DIR / "public",          # /opt/render/project/src/public
]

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
    uvicorn.run(app, host="0.0.0.0", port=8000)
