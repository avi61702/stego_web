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

        stderr = proc.stderr or ""
        stdout = proc.stdout or ""
        combined = stderr + stdout

        # ── Parse metrics from output ──────────────────────────────────────────
        # FIX: match "Wrong attempt N" (new main.cpp wording)
        attempt_counter = 0
        match = re.search(r"Wrong attempt (\d+)", stderr, re.IGNORECASE)
        if match:
            attempt_counter = int(match.group(1))

        # FIX: "Payload already destroyed" is the new wording for already-dead payloads
        self_destructed = (
            "SELF-DESTRUCT ACTIVATED" in stderr
            or "Payload already destroyed" in stderr
        )

        # FIX: genuine tampering vs wrong-password are now separate paths in main.cpp
        # "Metadata tampered or corrupted" only fires on actual structural corruption
        tamper_detected = "Metadata tampered or corrupted" in stderr

        integrity_ok = "Extraction successful" in stdout

        if success:
            file_size = Path(output_path).stat().st_size if Path(output_path).exists() else 0
            return {
                "status": "success",
                "output_file": str(output_path),
                "message": stdout,
                "metrics": {
                    "attempt_counter": attempt_counter,
                    "integrity_ok": integrity_ok,
                    "tamper_detected": tamper_detected,
                    "self_destructed": self_destructed,
                    "output_size_bytes": file_size,
                }
            }
        else:
            # Friendly error messages for the UI
            if self_destructed:
                error_msg = "Payload destroyed. Maximum wrong-password attempts exceeded."
            elif tamper_detected:
                error_msg = "Metadata tampered or corrupted — file may have been modified."
            else:
                error_msg = combined.strip() or "Extraction failed (wrong password or corrupted file)."

            return {
                "status": "failed",
                "error": error_msg,
                "metrics": {
                    "attempt_counter": attempt_counter,
                    "integrity_ok": False,
                    "tamper_detected": tamper_detected,
                    "self_destructed": self_destructed,
                }
            }
    finally:
        delete_file(Path(stego_path))