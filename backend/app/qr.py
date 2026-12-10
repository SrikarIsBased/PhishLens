"""Decode QR codes from an uploaded image using OpenCV."""
from __future__ import annotations

import cv2
import numpy as np


def decode_qr(image_bytes: bytes) -> list[str]:
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError("Could not read the image. Upload a PNG or JPG.")
    detector = cv2.QRCodeDetector()
    candidates = [img, cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)]
    # upscale small images, they decode much better
    h, w = img.shape[:2]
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
