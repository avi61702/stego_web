from celery import Celery
from .config import settings
from .steganography import hide, extract
from .utils import delete_file
from .metrics import compute_quality_metrics
from pathlib import Path
import re
import subprocess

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
    """
    Extract a hidden payload from a stego file.

    IMPORTANT — attempt-counter design:
    The C++ binary modifies stego_path IN-PLACE when a wrong password is given
    (it bumps the embedded attempt counter and, on the 3rd strike, randomises
    all LSBs).  We must therefore:

      1. NOT delete stego_path on failure — the modified file is the "evidence"
         the user must re-upload on their next attempt.
      2. Return stego_path as `updated_stego` so the API can serve it for
         download, forcing the client to hold the updated copy.
      3. Only delete stego_path on SUCCESS (payload already extracted, no
         further need for the container file).
    """
    try:
        from .steganography import STEGANOGRAPHY_BIN

        args = [str(STEGANOGRAPHY_BIN), "extract", str(stego_path), str(output_path), password]
        if compression == "zstd":
            args.append("zstd")

        proc = subprocess.run(args, capture_output=True, text=True, timeout=300)
        success = (proc.returncode == 0)

        stderr = proc.stderr or ""
        stdout = proc.stdout or ""

        # ── Parse attempt counter ──────────────────────────────────────────────
        attempt_counter = 0
        match = re.search(r"Wrong attempt (\d+)", stderr, re.IGNORECASE)
        if match:
            attempt_counter = int(match.group(1))

        self_destructed = (
            "SELF-DESTRUCT ACTIVATED" in stderr
            or "Payload already destroyed" in stderr
        )
        tamper_detected = "Metadata tampered or corrupted" in stderr
        integrity_ok    = "Extraction successful" in stdout

        # ── SUCCESS ────────────────────────────────────────────────────────────
        if success:
            file_size = Path(output_path).stat().st_size if Path(output_path).exists() else 0

            # Safe to delete the stego now — payload is extracted.
            delete_file(Path(stego_path))

            return {
                "status": "success",
                "output_file": str(output_path),
                "message": stdout,
                "metrics": {
                    "attempt_counter": 0,
                    "integrity_ok": True,
                    "tamper_detected": False,
                    "self_destructed": False,
                    "output_size_bytes": file_size,
                }
            }

        # ── FAILURE ────────────────────────────────────────────────────────────
        # The binary has already written the updated counter (or destroyed LSBs)
        # back into stego_path.  We return stego_path as `updated_stego` so the
        # FastAPI layer can expose it as a download.  The client MUST re-upload
        # this modified file on the next attempt — without it the counter resets.
        if self_destructed:
            error_msg = "Payload destroyed. Maximum wrong-password attempts exceeded."
        elif tamper_detected:
            error_msg = "Metadata tampered or corrupted — file may have been modified."
        else:
            error_msg = (stderr + stdout).strip() or "Wrong password or corrupted file."

        return {
            "status": "failed",
            "error": error_msg,
            # Expose the modified stego so the API can serve it for re-upload
            "updated_stego": str(stego_path),
            "metrics": {
                "attempt_counter": attempt_counter,
                "integrity_ok": False,
                "tamper_detected": tamper_detected,
                "self_destructed": self_destructed,
            }
        }

    except Exception as e:
        # Unexpected error — clean up everything
        delete_file(Path(stego_path))
        delete_file(Path(output_path))
        raise
    # NOTE: no `finally` delete here — intentional.
    # Stego is deleted on success above.
    # On failure it must survive so the client can download the updated copy.