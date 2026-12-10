"""Decode QR codes from an uploaded image using OpenCV."""
from __future__ import annotations

import os

from .config import MAX_IMAGE_PIXELS

# OpenCV refuses to allocate images above this many pixels (decompression-bomb guard).
# Must be set before cv2 is imported.
os.environ.setdefault("OPENCV_IO_MAX_IMAGE_PIXELS", str(MAX_IMAGE_PIXELS))

import cv2  # noqa: E402
import numpy as np  # noqa: E402

_SIGNATURES = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"BM")


def _looks_like_image(data: bytes) -> bool:
    return data.startswith(_SIGNATURES) or (data[:4] == b"RIFF" and data[8:12] == b"WEBP")


def decode_qr(image_bytes: bytes) -> list[str]:
    if not _looks_like_image(image_bytes):
        raise ValueError("Unsupported file. Upload a PNG, JPG, WebP or BMP image.")
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError("Could not read the image. Upload a PNG or JPG.")
    h, w = img.shape[:2]
    if h * w > MAX_IMAGE_PIXELS:
        raise ValueError("Image resolution is too large.")
    detector = cv2.QRCodeDetector()
    candidates = [img, cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)]
    # upscale small images, they decode much better
    if max(h, w) < 600:
        candidates.append(cv2.resize(img, None, fx=3, fy=3, interpolation=cv2.INTER_CUBIC))
    for c in candidates:
        try:
            ok, texts, _, _ = detector.detectAndDecodeMulti(c)
            found = [t for t in (texts if ok else []) if t]
            if found:
                return found
        except cv2.error:
            pass
        text, _, _ = detector.detectAndDecode(c)
        if text:
            return [text]
    return []
