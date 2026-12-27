import asyncio

# ФИКС ДЛЯ PYTHON 3.14
_loop = asyncio.new_event_loop()
asyncio.set_event_loop(_loop)

import io
import json
from contextlib import asynccontextmanager
from pathlib import Path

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
    await client.start()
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

        # Парсим метки
        try:
            point_list = json.loads(points) if points else []
        except Exception:
            point_list = []

        parts = []

        # 1. Метки (под каждой фоткой — те, что на скрине)
        if point_list:
            parts.append("📌 Метки на фото:")
            for i, p in enumerate(point_list, 1):
                parts.append(f"   {i}. {p}")

        # 2. Точные координаты
        if coords:
            parts.append(coords)

        # 3. Улица
        if street:
            parts.append(f"🏠 {street}")

        caption = "\n".join(parts) if parts else "Скриншот"

        await client.send_file("me", file_obj, caption=caption)

        contents = None
        file_obj.close()

        return JSONResponse({"ok": True})
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)

# ------------------------------------------------------------
# Раздача фронтенда: путь считается от файла, а не от рабочей директории.
# Если папки нет — не падаем, а пишем в лог и продолжаем работать.
# ------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent

# Пробуем несколько возможных мест, где может лежать public
candidates = [
    BASE_DIR.parent / "public",   # /opt/render/project/public
    BASE_DIR / "public",          # /opt/render/project/src/public
    BASE_DIR.parent / "src" / "public",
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
    print("⚠️ Папка public не найдена ни в одном из мест. Статика не смонтирована.")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
