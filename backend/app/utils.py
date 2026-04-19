import uuid
import shutil
import os
from pathlib import Path
from fastapi import HTTPException

def get_unique_filename(original: str) -> str:
    ext = Path(original).suffix
    return f"{uuid.uuid4().hex}{ext}"

async def save_upload_file(upload_file, destination: Path, max_size: int) -> Path:
    upload_file.file.seek(0, os.SEEK_END)
    size = upload_file.file.tell()
    upload_file.file.seek(0)
    if size > max_size:
        raise HTTPException(400, f"File too large. Max {max_size // (1024*1024)} MB")
    with destination.open("wb") as buffer:
        shutil.copyfileobj(upload_file.file, buffer)
    return destination

def delete_file(path: Path):
    if path and path.exists():
        path.unlink()