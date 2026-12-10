"""Draw the extension icons (indigo rounded square with a magnifying glass)."""
from pathlib import Path

import cv2
import numpy as np

OUT = Path(__file__).resolve().parents[2] / "extension" / "icons"
OUT.mkdir(parents=True, exist_ok=True)

S = 512
img = np.zeros((S, S, 4), np.uint8)
indigo = (229, 70, 79, 255)  # BGR(A) for #4f46e5
r = 110
cv2.rectangle(img, (r, 0), (S - r, S), indigo, -1)
cv2.rectangle(img, (0, r), (S, S - r), indigo, -1)
for cx, cy in [(r, r), (S - r, r), (r, S - r), (S - r, S - r)]:
    cv2.circle(img, (cx, cy), r, indigo, -1, cv2.LINE_AA)
white = (255, 255, 255, 255)
cv2.circle(img, (220, 220), 120, white, 38, cv2.LINE_AA)
cv2.line(img, (310, 310), (410, 410), white, 56, cv2.LINE_AA)

for size in (16, 48, 128):
    cv2.imwrite(str(OUT / f"icon{size}.png"), cv2.resize(img, (size, size), interpolation=cv2.INTER_AREA))
    print("wrote", size)
