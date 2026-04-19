from celery import Celery
from .config import settings
from .steganography import hide, extract
from .utils import delete_file
from .metrics import compute_quality_metrics
from pathlib import Path
import re

celery_app = Celery("stego_tasks", broker=settings.CELERY_BROKER_URL, backend=settings.CELERY_RESULT_BACKEND)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    task_track_started=True,
)

@celery_app.task(bind=True)
def process_hide(self, cover_path, secret_path, output_path, password, compression, use_qrng):
    try:
        success, msg = hide(cover_path, secret_path, output_path, password, compression, use_qrng)
        if success:
            # Compute PSNR/SSIM between cover and stego
            quality = compute_quality_metrics(cover_path, output_path)
            return {
                "status": "success",
                "output_file": str(output_path),
                "message": msg,
                "metrics": {
                    "psnr": quality.get("psnr"),
                    "ssim": quality.get("ssim")
                }
            }
        else:
            return {"status": "failed", "error": msg}
    finally:
        delete_file(Path(cover_path))
        delete_file(Path(secret_path))

@celery_app.task(bind=True)
def process_extract(self, stego_path, output_path, password, compression):
    try:
        import subprocess
        from .steganography import STEGANOGRAPHY_BIN
        args = [str(STEGANOGRAPHY_BIN), "extract", str(stego_path), str(output_path), password]
        if compression == "zstd":
            args.append("zstd")
        proc = subprocess.run(args, capture_output=True, text=True, timeout=300)
        success = (proc.returncode == 0)
        msg = proc.stdout or proc.stderr

        # Parse metrics from stderr
        attempt_counter = 0
        integrity_ok = False
        tamper_detected = False
        self_destructed = False

        if "Max attempts reached. Self‑destructing" in proc.stderr:
            self_destructed = True
        if "Metadata tampered" in proc.stderr:
            tamper_detected = True
        match = re.search(r"Attempt (\d+)", proc.stderr)
        if match:
            attempt_counter = int(match.group(1))
        if "Extraction successful" in proc.stdout:
            integrity_ok = True

        if success:
            file_size = Path(output_path).stat().st_size if Path(output_path).exists() else 0
            return {
                "status": "success",
                "output_file": str(output_path),
                "message": msg,
                "metrics": {
                    "attempt_counter": attempt_counter,
                    "integrity_ok": integrity_ok,
                    "tamper_detected": tamper_detected,
                    "self_destructed": self_destructed,
                    "output_size_bytes": file_size
                }
            }
        else:
            return {"status": "failed", "error": msg, "metrics": {"attempt_counter": attempt_counter}}
    finally:
        delete_file(Path(stego_path))