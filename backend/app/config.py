import os
from pathlib import Path

class Settings:
    BASE_DIR = Path(__file__).resolve().parent.parent
    UPLOAD_DIR = BASE_DIR / "uploads"
    RESULT_DIR = BASE_DIR / "results"
    UPLOAD_DIR.mkdir(exist_ok=True)
    RESULT_DIR.mkdir(exist_ok=True)

    REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
    CELERY_BROKER_URL = REDIS_URL
    CELERY_RESULT_BACKEND = REDIS_URL

    MAX_FILE_SIZE = 200 * 1024 * 1024
    CLEANUP_DELAY_SECONDS = 300

    ALLOWED_VIDEO_EXTENSIONS = {".mp4", ".avi", ".mov"}
    ALLOWED_IMAGE_EXTENSIONS = {".png", ".bmp"}

settings = Settings()