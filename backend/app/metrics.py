import cv2
import numpy as np
from pathlib import Path

def compute_psnr(img1, img2):
    """Compute PSNR between two images (assumed same size)."""
    mse = np.mean((img1.astype(float) - img2.astype(float)) ** 2)
    if mse == 0:
        return float('inf')
    return 10 * np.log10(255.0 * 255.0 / mse)

def compute_ssim(img1, img2):
    """Simplified SSIM (structural similarity)."""
    from skimage.metrics import structural_similarity
    # Convert to grayscale for SSIM
    gray1 = cv2.cvtColor(img1, cv2.COLOR_BGR2GRAY)
    gray2 = cv2.cvtColor(img2, cv2.COLOR_BGR2GRAY)
    return structural_similarity(gray1, gray2)

def compute_quality_metrics(cover_path, stego_path):
    """Return PSNR and SSIM as dict."""
    cover = cv2.imread(cover_path)
    stego = cv2.imread(stego_path)
    if cover is None or stego is None:
        return {"psnr": None, "ssim": None}
    psnr = compute_psnr(cover, stego)
    ssim = compute_ssim(cover, stego)
    return {"psnr": psnr, "ssim": ssim}

def attack_compression(video_path, quality=30):
    """Apply compression attack (using ffmpeg)."""
    import subprocess
    out_path = video_path + "_compressed.mp4"
    cmd = f"ffmpeg -y -i {video_path} -c:v libx264 -crf {quality} {out_path}"
    subprocess.run(cmd, shell=True, capture_output=True)
    return out_path

def attack_noise(video_path, intensity=0.02):
    """Add Gaussian noise to video frames."""
    import subprocess
    out_path = video_path + "_noise.mp4"
    # Use ffmpeg's noise filter
    cmd = f"ffmpeg -y -i {video_path} -vf noise=alls={intensity*100}:allf=t+u {out_path}"
    subprocess.run(cmd, shell=True, capture_output=True)
    return out_path

def attack_blur(video_path, sigma=5):
    """Apply Gaussian blur."""
    import subprocess
    out_path = video_path + "_blur.mp4"
    cmd = f"ffmpeg -y -i {video_path} -vf gblur=sigma={sigma} {out_path}"
    subprocess.run(cmd, shell=True, capture_output=True)
    return out_path