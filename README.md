# 🔎 PhishLens — see through scams before you click

PhishLens checks a **suspicious link, SMS/WhatsApp message, or UPI QR code** and tells you, in plain language:

- a **verdict**: Low Risk / Suspicious / High Risk / Inconclusive
- a **risk score** from 0 to 100
- the **evidence**: every rule or model signal that fired, with the risky words highlighted in the message
- **what to do next** (including 1930 and cybercrime.gov.in when money may already be lost)

Built in one day at the SHORe hackathon (10 Dec 2026).

## The problem

India's National Cyber Crime Reporting Portal received over a million financial-fraud complaints in 2023 alone (I4C), most of them simple social-engineering tricks:
fake KYC links, "pay to receive" UPI collect requests, fake electricity-bill disconnection SMS, task/job scams,
and "digital arrest" calls. Existing tools either say "unsafe" with no reason, or need technical knowledge.
People need an answer they can understand and act on **before** they click, pay or share an OTP.

## What makes it different

| | |
|---|---|
| **Hybrid detection** | 30+ hand-written rules tuned for Indian scams **plus** a machine-learning URL classifier trained on a public dataset. Rules catch new campaigns the model has never seen; the model catches odd-looking URLs no rule describes. |
| **Explainable** | Every point in the score comes from a named signal you can read. Message text is highlighted where the scam language is. |
| **UPI & QR aware** | Decodes a QR image and shows who the money really goes to, the pre-filled amount, and mismatches like "PhonePe Refund Team" paying to a random `@ybl` ID. |
| **Look-alike domains** | Detects `paytrn` → `paytm`, `amaz0n` → `amazon`, brand names on unofficial domains (`sbi-kyc-update.online`), IP-address links, punycode, shorteners, APK downloads. |
| **Honest ML** | The model's metrics are measured on a held-out test split and shown in the app, with their limits stated. |

## Architecture

```
React + Vite + Tailwind (frontend/)          FastAPI (backend/)
┌──────────────────────────────┐   /api    ┌───────────────────────────────────────────┐
│ Landing page                 │ ────────▶ │ /api/scan/url      rules.analyze_url       │
│ Link / Message / QR scanners │           │                    + ml.url_phish_prob      │
│ Result: gauge, evidence,     │ ◀──────── │ /api/scan/message  rules.analyze_message    │
│ highlights, recommendations  │   JSON    │                    + score each link inside │
│ Model metrics card           │           │ /api/scan/qr       OpenCV QR decode → UPI   │
└──────────────────────────────┘           │                    or URL or text analysis  │
                                           │ /api/model         held-out test metrics    │
                                           └───────────────────────────────────────────┘
```

**Scoring.** Each rule has a weight (e.g. "asks for OTP/PIN" +35, "look-alike brand domain" +45,
"official domain" −40). For URLs the rule total is blended with the ML probability
(`max(rules, 0.55·rules + 0.45·ML)`), so a strong rule always wins and ML adds weight when it agrees.
For messages, the message score and the worst link inside it are combined. ≥60 is High Risk, ≥30 Suspicious.
"Inconclusive" is returned when there is too little to go on (very short text with no signals, or an unreadable QR).

**ML model.** `backend/ml/train.py` — character 3–5-gram TF-IDF + Logistic Regression on the
[PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967) (UCI, CC BY 4.0, ~235k URLs).
The scheme and `www.` are stripped before training because nearly all legitimate URLs in that dataset
start with `https://www.`, which would otherwise let the model cheat. 80/20 stratified split, metrics in
`backend/ml/metrics.json` and in the app's "How it works" section.

## Setup (Windows, macOS or Linux)

Requirements: **Python 3.11+** and **Node.js 20+**.

### 1. Backend

```powershell
cd backend
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python ml/train.py                # downloads the dataset (~1 time) and trains the URL model
uvicorn app.main:app --port 8000 --reload
```

The API runs at http://127.0.0.1:8000 (interactive docs at `/docs`). Without `ml/train.py` the app still
works using rules only.

### 2. Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. Vite proxies `/api` to the backend on port 8000.

### Check the demo examples from the command line

```powershell
cd backend
.venv\Scripts\python scripts\check_examples.py
```

## Demo script (2 minutes)

1. **Landing page (10 s).** "PhishLens tells you if a link, message or QR is a scam, and *why*."
2. **Message → "KYC + OTP" example (30 s).** Score 100, High Risk. Point at the highlighted words
   (BLOCKED, OTP, KYC) and the evidence list. Scroll to "Links found in the message": the link is
   scored separately as a brand name on an unofficial `.online` domain.
3. **Message → "Pay-to-receive refund" (20 s).** Explain the UPI rule: *your PIN only ever sends money*.
4. **Link → "Look-alike Paytm" (20 s).** `paytrn-rewards.xyz` is flagged as a look-alike of Paytm
   (`rn` looks like `m`), plus the ML model's probability.
5. **Link → "Real SBI" (10 s).** Low Risk, "Official domain". Shows we don't flag everything.
6. **QR → "Fake refund UPI QR" (20 s).** Decoded payee `refund.desk7781@ybl`, pre-filled ₹4999,
   name says "PhonePe Refund Team": mismatch + bait note → High Risk. Then "Normal shop UPI QR" → Low Risk.
7. **Dark mode toggle + "How it works" (10 s).** Pipeline and the ML model's held-out metrics.

## Libraries and data used

- Backend: [FastAPI](https://fastapi.tiangolo.com/), [Uvicorn](https://www.uvicorn.org/),
  [scikit-learn](https://scikit-learn.org/), [pandas](https://pandas.pydata.org/), NumPy, joblib,
  [OpenCV](https://opencv.org/) (QR decoding and demo QR generation), python-multipart
- Frontend: [React](https://react.dev/), [Vite](https://vite.dev/) (project created with `npm create vite`, React template),
  [Tailwind CSS v4](https://tailwindcss.com/)
- Dataset: PhiUSIIL Phishing URL Dataset — A. Prasad & S. Chandra (2024), UCI Machine Learning Repository, CC BY 4.0
- Brand/domain lists, rules, scoring and UI were written during the hackathon. Demo messages and QR codes are made-up examples.

## Limitations and next steps

- Benchmark accuracy is higher than real-world accuracy: PhiUSIIL's legitimate URLs are mostly homepages.
  That is why the model is one signal among many and never the only reason for a verdict.
- No live lookups (WHOIS age, Safe Browsing, redirects) yet, so a brand-new phishing domain with a clean name
  relies on the rules.
- Next: browser extension that warns on page load, Hindi/Telugu explanations, WhatsApp share-to-scan,
  PDF report for filing a cybercrime complaint.
