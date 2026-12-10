"""Generate the demo QR images shown in the UI (frontend/public/demo)."""
from pathlib import Path

import cv2
import numpy as np

OUT = Path(__file__).resolve().parents[2] / "frontend" / "public" / "demo"
OUT.mkdir(parents=True, exist_ok=True)

DEMOS = {
    "qr-refund-upi.png": "upi://pay?pa=refund.desk7781@ybl&pn=PhonePe%20Refund%20Team&am=4999&tn=Scan%20to%20receive%20refund&cu=INR",
    "qr-phish-url.png": "http://paytm-kyc-verify.top/login?ref=qr",
    "qr-shop-upi.png": "upi://pay?pa=sharmagenstore@okaxis&pn=Sharma%20General%20Store&cu=INR",
}

enc = cv2.QRCodeEncoder.create()
for name, payload in DEMOS.items():
    img = enc.encode(payload)
    img = cv2.resize(img, None, fx=10, fy=10, interpolation=cv2.INTER_NEAREST)
    img = cv2.copyMakeBorder(img, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    cv2.imwrite(str(OUT / name), img)
    print("wrote", name)
