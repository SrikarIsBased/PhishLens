# 🔎 PhishLens — see through scams before you click

PhishLens checks a **suspicious link, SMS/WhatsApp message, or UPI QR code** and tells you, in plain language
(English, हिन्दी or తెలుగు):

- a **verdict**: Low Risk / Suspicious / High Risk / Inconclusive
- a **risk score** from 0 to 100 that is the sum of named, explained signals
- the **evidence**, with the risky words highlighted inside the message
- **what to do next**, plus a printable report for a cybercrime complaint

It also ships as a **Chrome extension** that puts a risk score on the toolbar and blocks risky pages with a warning banner.

Built at the SHORe hackathon (10 Dec 2026).

## The problem

India's National Cyber Crime Reporting Portal received over a million financial-fraud complaints in 2023 alone (I4C),
most of them simple social-engineering tricks: fake KYC links, "pay to receive" UPI collect requests, fake
electricity-bill disconnection SMS, task/job scams and "digital arrest" calls. Existing tools either say "unsafe" with
no reason, or need technical knowledge. People need an answer they can understand and act on **before** they click,
pay or share an OTP.

## Features

| | |
|---|---|
| **Hybrid detection** | 30+ hand-written rules tuned for Indian scams, a machine-learning model trained on 219k real sites, and live lookups. Rules catch new campaigns the model has never seen; the model catches odd-looking domains no rule describes. |
| **Explainable score** | The risk score is literally the sum of the evidence weights (e.g. "asks for OTP" +35, "official domain" −40), so every point has a reason you can read. |
| **Message highlighting** | Scam phrases (OTP, BLOCKED, KYC, "approve the collect request") are highlighted in the text. Links inside a message are scored separately. |
| **UPI & QR aware** | Upload a QR screenshot: PhishLens decodes it and shows who really gets paid, the pre-filled amount, and mismatches like "PhonePe Refund Team" paying to a random `@ybl` ID. |
| **Look-alike domains** | `paytrn` → paytm (`rn` looks like `m`), `amaz0n`, brand names on unofficial domains (`sbi-kyc-update.online`), IP-address links, punycode, `.apk` downloads, free-hosting sites (`*.web.app`, `*.github.io` …). |
| **Live checks** | Domain registration age via RDAP ("registered 3 days ago"), short-link expansion with HEAD requests only (bit.ly, tinyurl … are followed to their real destination), Tranco top-20k popularity to avoid flagging real sites. |
| **Hindi & Telugu** | One click switches verdicts, evidence titles and advice to हिन्दी or తెలుగు. |
| **Report & share** | Printable/PDF report with the evidence and the steps for 1930 / cybercrime.gov.in, a one-tap "copy warning for family" message, and native share on phones. |
| **History** | Recent scans are kept in your browser only (localStorage). |
| **Chrome extension** | Toolbar badge with the score of every page, full-width warning on High Risk pages (shadow DOM so the page can't hide it), popup with the top reasons and a link to the full explanation. |

## Architecture

```
 Chrome extension (extension/)     React + Vite + Tailwind (frontend/)
 badge · warning banner · popup    landing · Link / Message / QR scanners · results · history · report
            │                                   │
            └──────────── POST /api/... ────────┘
                               ▼
 FastAPI (backend/app)
 ├─ rules.py    URL / message / UPI rules, brand + look-alike detection, Tranco popularity, free-hosting list
 ├─ ml.py       hostname classifier (ml/url_model.joblib)
 ├─ live.py     RDAP domain age, HEAD-only short-link expansion (cached, 4 s timeouts)
 ├─ qr.py       OpenCV QR decoding → UPI / URL / text
 ├─ scoring.py  evidence → score, verdict, recommendations
 └─ main.py     /api/scan/url · /api/scan/message · /api/scan/qr · /api/model · /api/health
```

### Scoring

Each signal is an `Evidence(label, detail, weight)`. The score is `clamp(sum(weights), 0, 100)`;
≥60 is **High Risk**, ≥30 **Suspicious**, otherwise **Low Risk**. **Inconclusive** means too little to go on
(very short text with no signals, an unreadable QR, or a URL where the only signal is an undecided model).

- The ML model contributes between −10 and +35 points, so it can raise a link to Suspicious on its own but never to
  High Risk: that always needs a rule to agree.
- Official brand domains (−40) and top-20k sites (−25) switch the model off, because a model that only sees a name
  shouldn't overrule a known-good domain.
- A short link that is successfully expanded scores exactly as its destination (+5 for hiding it).
- In a message, a dangerous link counts fully on its own and adds 60 % of its score on top of scam language.

### The ML model, honestly

`backend/ml/train.py` trains on the [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967)
(UCI, CC BY 4.0). Two problems in the raw data would have produced impressive but meaningless numbers, so:

1. **Hostname only.** Almost every legitimate URL in PhiUSIIL is a bare homepage, while phishing URLs have paths.
   A full-URL model learns "has a path = phishing" and flagged `github.com/login` at 100 %. The model now sees only
   the hostname; paths are judged by the rules.
2. **One row per hostname**, so the same site can't sit in both training and test data.

Four models were trained on 70 %, compared on a 10 % validation split, and the winner was measured once on the
held-out 20 % test split (43,819 sites):

| Model | Val AUC | Test AUC | Test F1 |
|---|---|---|---|
| char 2–5-gram TF-IDF + Logistic Regression | 0.919 | 0.922 | 0.824 |
| 15 lexical features + HistGradientBoosting | 0.898 | 0.902 | 0.808 |
| n-grams + lexical features + Logistic Regression | 0.921 | 0.924 | 0.832 |
| **★ average of LR (n-grams) and HGB (lexical)** | **0.923** | **0.926** | **0.833** |

Selected model on test: accuracy 88.3 %, precision 91.8 %, recall 76.3 %. Real-world numbers will be lower than any
benchmark, which is why the model is one signal among several. Full numbers: `backend/ml/metrics.json`, also shown in the app.

## Setup

Requirements: **Python 3.11+**, **Node.js 20+**, internet access for the live checks (optional).

### 1. Backend

```powershell
cd backend
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000 --reload --reload-dir app
```

The trained model is included (`backend/ml/url_model.joblib`). To retrain it yourself (downloads the dataset from UCI,
which can take a while, then about 5 minutes of training): `python ml/train.py`.

API docs: http://127.0.0.1:8000/docs

### 2. Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173 (Vite proxies `/api` to port 8000).

### 3. Chrome extension (optional)

1. Keep the backend running on port 8000.
2. Open `chrome://extensions`, switch on **Developer mode**, click **Load unpacked** and choose the `extension/` folder.
3. Visit any site: the toolbar badge shows its score. Click the icon for the reasons; High Risk pages get a red banner.

The extension only sends page addresses to the API address in its Options page (default: this computer).

### Tests

```powershell
cd backend
pip install -r requirements-dev.txt
python -m pytest -q
```

38 tests cover phishing and legitimate URLs, look-alike detection, message scams, UPI QR codes, score consistency and
the API (including QR upload). `scripts/check_examples.py` prints the verdict of every demo example and
`scripts/probe_urls.py` checks a list of real sites for false positives.

## Demo script (2 minutes)

1. **Landing page (10 s).** "PhishLens tells you if a link, message or QR is a scam, *why*, and what to do."
2. **Message → "KYC + OTP" (25 s).** 100/100 High Risk. Point at the highlighted words and the evidence list; the
   link inside is scored separately.
3. **Switch to తెలుగు / हिन्दी (10 s)** on the same result.
4. **Message → "Pay-to-receive refund" (15 s).** "Your PIN only ever sends money."
5. **Link → "Look-alike Paytm" (15 s).** `paytrn-rewards.xyz`: look-alike of Paytm plus the ML probability.
   Then **"Real SBI"**: Low Risk, official domain. We don't flag everything.
6. **Link → "Short link (live expand)" (15 s).** Shows the redirect chain and scores the real destination.
7. **QR → "Fake refund UPI QR" (15 s).** Payee `refund.desk7781@ybl`, ₹4999 pre-filled, name claims PhonePe → High Risk.
   Then "Normal shop UPI QR" → Low Risk.
8. **Download report (5 s)** → printable complaint report with 1930 / cybercrime.gov.in steps.
9. **Chrome extension (10 s).** Open a phishing-looking URL: red banner + badge.
10. **How it works (10 s).** Model comparison table and the honest-ML story.

## Project structure

```
backend/   FastAPI app, rules, ML training (ml/), tests, helper scripts
frontend/  React + Vite + Tailwind v4 web app
extension/ Chrome Manifest V3 extension
```

## Libraries, data and credits

- Backend: [FastAPI](https://fastapi.tiangolo.com/), [Uvicorn](https://www.uvicorn.org/),
  [scikit-learn](https://scikit-learn.org/), [pandas](https://pandas.pydata.org/), NumPy, joblib,
  [OpenCV](https://opencv.org/) (QR decoding, demo QR and icon generation), python-multipart; pytest + httpx for tests
- Frontend: [React](https://react.dev/), [Vite](https://vite.dev/) (project created with `npm create vite`, React template),
  [Tailwind CSS v4](https://tailwindcss.com/)
- Data: PhiUSIIL Phishing URL Dataset — A. Prasad & S. Chandra (2024), UCI ML Repository, CC BY 4.0;
  [Tranco](https://tranco-list.eu/) top sites list (Le Pochat et al., NDSS 2019), top 20,000 domains stored in
  `backend/app/data/top_domains.txt`; domain ages from public RDAP via [rdap.org](https://rdap.org/)
- Rules, brand lists, scoring, translations, UI and extension were written during the hackathon.
  Demo messages and QR codes are made-up examples.

## Limitations

- Benchmark scores overstate real-world accuracy; the model sees only the hostname.
- Domain-age lookups don't work for TLDs without RDAP (for example `.edu`), and depend on internet access.
- Hindi/Telugu cover verdicts, evidence titles and advice; the longer evidence details are still in English.
- Rules are tuned for Indian scam patterns; other regions would need their own brand list and phrases.
