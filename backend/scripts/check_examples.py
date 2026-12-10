"""Run every built-in demo example through the scorer and print the verdicts.

Usage (from backend/):  .venv\\Scripts\\python scripts\\check_examples.py
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.scoring import score_message, score_upi, score_url  # noqa: E402

src = (Path(__file__).resolve().parents[2] / "frontend" / "src" / "examples.js").read_text(encoding="utf-8")
urls = re.findall(r"label: '([^']+)', value: '([^']+)'", src.split("MESSAGE_EXAMPLES")[0])
msgs = re.findall(r"label: '([^']+)',\s*value: '([^']+)'", src.split("MESSAGE_EXAMPLES")[1].split("QR_EXAMPLES")[0])

print("URLS")
for label, u in urls:
    r = score_url(u)
    print(f"  {r['risk_score']:>3} {r['verdict']:<12} {label:<20} ml={r['ml']} top={[e['label'] for e in r['evidence'][:3]]}")
print("MESSAGES")
for label, m in msgs:
    r = score_message(m)
    print(f"  {r['risk_score']:>3} {r['verdict']:<12} {label:<20} top={[e['label'] for e in r['evidence'][:3]]}")
print("UPI")
for u in ["upi://pay?pa=refund.desk7781@ybl&pn=PhonePe%20Refund%20Team&am=4999&tn=Scan%20to%20receive%20refund&cu=INR",
          "upi://pay?pa=sharmagenstore@okaxis&pn=Sharma%20General%20Store&cu=INR"]:
    r = score_upi(u)
    print(f"  {r['risk_score']:>3} {r['verdict']:<12} top={[e['label'] for e in r['evidence'][:3]]}")
