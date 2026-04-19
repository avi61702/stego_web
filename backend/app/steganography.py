import subprocess
from pathlib import Path

STEGANOGRAPHY_BIN = Path(__file__).parent.parent / "steganography"

def _run(args, timeout=300):
    proc = subprocess.run([str(STEGANOGRAPHY_BIN)] + args,
                          capture_output=True, text=True, timeout=timeout)
    return proc.stdout, proc.stderr, proc.returncode

def hide(cover, secret, output, password, compression="zstd", use_qrng=False):
    args = ["hide", str(cover), str(secret), str(output), password]
    if compression == "zstd":
        args.append("zstd")
    if use_qrng:
        args.append("qrng") if compression == "none" else args.append("both")
    stdout, stderr, rc = _run(args)
    return rc == 0, stdout or stderr

def extract(stego, output, password, compression="zstd"):
    args = ["extract", str(stego), str(output), password]
    if compression == "zstd":
        args.append("zstd")
    stdout, stderr, rc = _run(args)
    return rc == 0, stdout or stderr