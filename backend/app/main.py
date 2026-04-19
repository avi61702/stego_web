from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from celery.result import AsyncResult
from .config import settings
from .utils import get_unique_filename, save_upload_file, delete_file
from .tasks import process_hide, process_extract
from .models import TaskResponse
from .metrics import attack_compression, attack_noise, attack_blur
import uuid
from pathlib import Path
import threading

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)


@app.post("/hide", response_model=TaskResponse)
async def hide_endpoint(
    cover: UploadFile = File(...),
    secret: UploadFile = File(...),
    password: str = Form(...),
    compression: str = Form("zstd"),
    use_qrng: bool = Form(False)
):
    ext = Path(cover.filename).suffix.lower()
    if ext not in settings.ALLOWED_VIDEO_EXTENSIONS and ext not in settings.ALLOWED_IMAGE_EXTENSIONS:
        raise HTTPException(400, "Cover file must be .mp4/.avi/.mov/.png/.bmp")

    cover_path  = settings.UPLOAD_DIR / get_unique_filename(cover.filename)
    secret_path = settings.UPLOAD_DIR / get_unique_filename(secret.filename)
    output_path = settings.RESULT_DIR / f"stego_{uuid.uuid4().hex}{ext}"

    await save_upload_file(cover,  cover_path,  settings.MAX_FILE_SIZE)
    await save_upload_file(secret, secret_path, settings.MAX_FILE_SIZE)

    task = process_hide.delay(
        str(cover_path), str(secret_path), str(output_path),
        password, compression, use_qrng
    )
    return TaskResponse(task_id=task.id, task_type="hide", status="pending")


@app.post("/extract", response_model=TaskResponse)
async def extract_endpoint(
    stego: UploadFile = File(...),
    password: str = Form(...),
    compression: str = Form("zstd")
):
    ext = Path(stego.filename).suffix.lower()
    if ext not in settings.ALLOWED_VIDEO_EXTENSIONS and ext not in settings.ALLOWED_IMAGE_EXTENSIONS:
        raise HTTPException(400, "Stego file must be .mp4/.avi/.mov/.png/.bmp")

    stego_path  = settings.UPLOAD_DIR / get_unique_filename(stego.filename)
    output_path = settings.RESULT_DIR / f"recovered_{uuid.uuid4().hex}.bin"

    await save_upload_file(stego, stego_path, settings.MAX_FILE_SIZE)

    task = process_extract.delay(str(stego_path), str(output_path), password, compression)
    return TaskResponse(task_id=task.id, task_type="extract", status="pending")


@app.get("/task/{task_id}")
def get_task(task_id: str, task_type: str):
    if task_type == "hide":
        task = process_hide.AsyncResult(task_id)
    elif task_type == "extract":
        task = process_extract.AsyncResult(task_id)
    else:
        raise HTTPException(400, "Invalid task_type")

    if task.state == "PENDING":
        return {"status": "pending"}

    elif task.state == "SUCCESS":
        result = task.result

        if result.get("status") == "success":
            return {
                "status": "success",
                "download_url": f"/download/{Path(result['output_file']).name}",
                "metrics": result.get("metrics")
            }

        else:
            # ── FAILED extraction ─────────────────────────────────────────────
            # If the binary modified the stego in-place (counter bumped / self-
            # destructed), expose it as updated_stego_url.  The client must
            # download it and re-upload it on the next attempt — this is what
            # enforces the 3-strike limit across independent HTTP requests.
            response = {
                "status": "failed",
                "error": result.get("error"),
                "metrics": result.get("metrics")
            }

            updated_stego = result.get("updated_stego")
            if updated_stego and Path(updated_stego).exists():
                fname = Path(updated_stego).name
                response["updated_stego_url"] = f"/download_upload/{fname}"

            return response

    elif task.state == "FAILURE":
        return {"status": "failed", "error": str(task.info)}

    else:
        return {"status": task.state}


@app.get("/download/{filename}")
def download_result(filename: str):
    """Serve a file from the RESULTS directory (extracted payload, stego output)."""
    # Basic path-traversal guard
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(400, "Invalid filename")

    file_path = settings.RESULT_DIR / filename
    if not file_path.exists():
        raise HTTPException(404, "File not found")

    threading.Timer(settings.CLEANUP_DELAY_SECONDS, delete_file, args=[file_path]).start()
    return FileResponse(file_path, filename=filename, media_type="application/octet-stream")


@app.get("/download_upload/{filename}")
def download_upload(filename: str):
    """
    Serve a file from the UPLOADS directory.

    Used exclusively for returning the modified stego file after a failed
    extraction attempt.  The binary has already bumped the attempt counter
    (or self-destructed LSBs) inside this file; the client downloads it and
    must re-upload it on the next attempt.

    We schedule cleanup with the same delay used for result files so the
    temp file is eventually removed regardless of whether the client fetches it.
    """
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(400, "Invalid filename")

    file_path = settings.UPLOAD_DIR / filename
    if not file_path.exists():
        raise HTTPException(404, "File not found")

    threading.Timer(settings.CLEANUP_DELAY_SECONDS, delete_file, args=[file_path]).start()
    return FileResponse(file_path, filename=filename, media_type="application/octet-stream")


@app.post("/attack_simulate")
async def attack_simulate(
    stego: UploadFile = File(...),
    attack_type: str = Form(...)   # "compression" | "noise" | "blur"
):
    ext = Path(stego.filename).suffix.lower()
    if ext not in settings.ALLOWED_VIDEO_EXTENSIONS:
        raise HTTPException(400, "Only video files supported for attack simulation")

    stego_path = settings.UPLOAD_DIR / get_unique_filename(stego.filename)
    await save_upload_file(stego, stego_path, settings.MAX_FILE_SIZE)

    try:
        if attack_type == "compression":
            attacked_path = attack_compression(str(stego_path), quality=30)
        elif attack_type == "noise":
            attacked_path = attack_noise(str(stego_path), intensity=0.02)
        elif attack_type == "blur":
            attacked_path = attack_blur(str(stego_path), sigma=5)
        else:
            raise HTTPException(400, "Invalid attack type")

        return FileResponse(
            attacked_path,
            filename=f"attacked_{attack_type}_{stego.filename}",
            media_type="video/mp4"
        )
    finally:
        delete_file(stego_path)