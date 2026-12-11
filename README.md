# 🔎 PhishLens — see through scams before you click

PhishLens checks a **suspicious link, SMS/WhatsApp message, or UPI QR code** and tells you, in plain language
(English, हिन्दी or తెలుగు):

- a **verdict**: Safe / Suspicious / Malicious / Unknown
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
| **Hindi & Telugu** | The whole interface, every explanation, the advice and the printable report in English, हिन्दी or తెలుగు. Signed-in users' choice is saved to their account. |
| **Report & share** | Printable/PDF report with the evidence and the steps for 1930 / cybercrime.gov.in, a one-tap "copy warning for family" message, and native share on phones. |
| **History** | Recent scans are kept in your browser only (localStorage). |
| **Chrome extension** | Toolbar badge with the score of every page, full-width warning on Malicious pages (shadow DOM so the page can't hide it), popup with the top reasons and a link to the full explanation. |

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
≥60 is **Malicious**, ≥30 **Suspicious**. Below 30 the verdict is **Safe** only when there is positive evidence
(an official brand domain, a top-20k site, a domain registered for 3+ years, or a short link whose destination is one
of those). Everything else is **Unknown**: "no warning signs found" is never reported as safe, and neither is a
"looks normal" from the ML model on its own. Thresholds live in `backend/app/config.py` with a `SCORING_VERSION`,
and every result carries `versions: {scoring, model}`.

- The ML model contributes between −10 and +35 points, so it can raise a link to Suspicious on its own but never to
  Malicious: that always needs a rule to agree.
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

Version **url-hostname-v2** (`ml/model_registry.json` keeps every version). Four models were trained on 70 %,
compared on a 10 % validation split; the calibration method and the operating thresholds were also chosen on
validation. The test split (43,819 sites) was used once, for these numbers:

| Model | Val AUC | Test AUC | Test F1 | Test FPR |
|---|---|---|---|---|
| char n-gram TF-IDF + LogisticRegression | 0.918 | 0.919 | 0.821 | 0.087 |
| 15 lexical features + HistGradientBoosting | 0.898 | 0.900 | 0.804 | 0.048 |
| average of LR(n-grams) and HGB(lexical) | 0.921 | 0.923 | 0.831 | 0.048 |
| **★ stacked: HGB on lexical features + out-of-fold n-gram LR** | 0.923 | 0.924 | 0.832 | 0.057 |

Selected model, Platt-calibrated, on test at 0.5: precision 93.8%, recall 74.7%,
**false-positive rate 3.1%, miss rate 25.3%**, Brier 0.0891, calibration error (ECE)
0.0035 (uncalibrated: 0.0468). Stricter operating point: FPR 1.1%
at recall 70.6%.

**Outside the dataset**, where it matters:
- On 17,212 Tranco top-20k domains not in PhiUSIIL the model alone flags **20.9%**
  at 0.5. That is far worse than the in-dataset FPR: unfamiliar short or foreign names look "phishy" to a
  name-only model (some flagged entries, like `google.cf`, really are abusive). The app never uses the model on the
  top 20k, and the model alone can't make anything Malicious.
- On 287 fresh OpenPhish hosts (snapshot 2026-12-10) it scores 94.8% ≥ 0.5.
- **End to end** (rules + ML, no live lookups): v2 marks 89% of the OpenPhish URLs Suspicious or
  Malicious (72% Malicious; v1: 66%), and flags 9.6% of
  Tranco rank 20k–40k domains (v1: 8.2%). With live domain age and threat intel the numbers differ.

Probabilities are calibrated to PhiUSIIL's 38% phishing share, much higher than real traffic.
Live model scores are logged (no inputs) and compared with the test distribution (PSI) at `GET /api/admin/model/drift`.
Retrain with `python ml/train.py` from `backend/`. Full numbers: `backend/ml/metrics.json`, also shown in the app.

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
3. Visit any site: the toolbar badge shows its score. Click the icon for the reasons; Malicious pages get a red banner.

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
2. **Message → "KYC + OTP" (25 s).** 100/100 Malicious. Point at the highlighted words and the evidence list; the
   link inside is scored separately.
3. **Switch to తెలుగు / हिन्दी (10 s)** on the same result.
4. **Message → "Pay-to-receive refund" (15 s).** "Your PIN only ever sends money."
5. **Link → "Look-alike Paytm" (15 s).** `paytrn-rewards.xyz`: look-alike of Paytm plus the ML probability.
   Then **"Real SBI"**: Safe, official domain. We don't flag everything.
6. **Link → "Short link (live expand)" (15 s).** Shows the redirect chain and scores the real destination.
7. **QR → "Fake refund UPI QR" (15 s).** Payee `refund.desk7781@ybl`, ₹4999 pre-filled, name claims PhonePe → Malicious.
   Then "Normal shop UPI QR" → Unknown (no warning signs, but a QR alone can never prove who is behind it).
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
- The Hindi and Telugu translations were written with AI assistance and have not yet been reviewed by native speakers.
  Scam detection itself works on English text; Hindi/Telugu *messages* are not yet analysed for scam language.
- Rules are tuned for Indian scam patterns; other regions would need their own brand list and phrases.

## Security configuration

All settings come from environment variables (see `backend/app/config.py`); nothing secret is in the code.

| Variable | Default | Purpose |
|---|---|---|
| `PHISHLENS_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated origins allowed to call the API |
| `PHISHLENS_CORS_ORIGIN_REGEX` | Chrome extension ids | Extra origins by pattern |
| `PHISHLENS_RATE_LIMIT_PER_MIN` | `30` | Scans per client IP per minute (429 + `Retry-After` beyond it) |
| `PHISHLENS_TRUST_PROXY` | `0` | Set to `1` only behind your own reverse proxy, to rate-limit by `X-Forwarded-For` |
| `PHISHLENS_MAX_UPLOAD_BYTES` | 8 MB | QR upload cap, enforced while streaming |
| `PHISHLENS_MAX_IMAGE_PIXELS` | 25 M | Decompression-bomb guard for QR images |

Outbound requests to user-supplied links (short-link expansion) go only through `backend/app/safe_fetch.py`:
http/https on ports 80/443, every DNS answer must be a public address, the connection is pinned to the checked IP
(no DNS rebinding), HEAD only, max 5 redirects each re-validated, 4 s per hop and 10 s total.

## Accounts and privacy

Scanning never needs an account. Guests get 50 scans a day (per keyed-hashed IP), signed-in users 500.

- **Sign-in**: email + password (scrypt hash, salted). The session is a random token in an `HttpOnly`,
  `SameSite=Lax` cookie; the database stores only its SHA-256. Login and registration are throttled per IP and
  per email, and the error never reveals whether an email is registered.
- **History is opt-in.** With it off (the default) PhishLens keeps no copy of what you scanned: only the kind,
  verdict, score and versions are stored, for aggregate statistics. With it on, your scans and full results are
  saved to your account and can be reopened (`/api/scans/{id}`, owner only).
- **Clear history** removes the saved inputs and results; **Delete account** (password required) removes the
  account and sessions. Raw IP addresses are never stored.
- Data lives in SQLite (`backend/data/phishlens.db`) for development and PostgreSQL in Docker, set by
  `PHISHLENS_DATABASE_URL`. See `backend/.env.example` for every setting.

| Endpoint | Purpose |
|---|---|
| `POST /api/auth/register`, `/login`, `/logout` | Account and session |
| `GET/PATCH /api/me` | Profile, `history_opt_in`, `language` |
| `GET/DELETE /api/me/history` | Saved scans |
| `GET /api/scans/{id}` | One saved scan (owner only) |
| `DELETE /api/me` | Delete account |

## Email analysis

Upload a `.eml` file or paste the original message source (Gmail: *Show original*; Outlook: *Internet headers*).
`POST /api/scan/email` (multipart `file`). PhishLens checks:

- **Authentication**: SPF / DKIM / DMARC results from the `Authentication-Results` / `Received-SPF` headers the
  receiving server added. PhishLens does not re-verify signatures itself, and says so in the result.
- **Sender identity**: brand named in the sender name or subject but sent from another domain (or a free mailbox),
  an email address faked inside the display name, `Reply-To` on a different domain, `Return-Path` mismatch.
- **Body**: the same scam-language rules as SMS, with highlights; every link (including HTML `href`s) is scored
  like a URL, and links whose visible text shows a different domain than they open are flagged.
- **Attachments, metadata only, never opened**: executables and scripts, double extensions (`invoice.pdf.exe`),
  macro-enabled Office files, HTML attachments, archives.

Demo emails are in `frontend/public/demo/*.eml` (fictional senders and domains).

## Threat intelligence

Live URL scans are also checked against threat-intelligence sources behind one provider interface
(`backend/app/intel.py`): parallel lookups, a 6 s overall timeout, per-provider rate limits, and caching
(6 h for listings, 30 min for "not listed"). Errors and timeouts are shown as "unavailable", never as clean.

| Provider | Needs | What is sent |
|---|---|---|
| OpenPhish community feed | nothing (on by default) | nothing: the feed is downloaded every 6 h and searched locally |
| Google Safe Browsing v4 | `PHISHLENS_SAFE_BROWSING_KEY` | the URL |
| URLhaus (abuse.ch) | `PHISHLENS_URLHAUS_KEY` | the URL |
| PhishTank | `PHISHLENS_PHISHTANK_KEY` (registration closed to new users) | the URL |
| VirusTotal | `PHISHLENS_VIRUSTOTAL_KEY` | an existing-report lookup only; PhishLens never submits URLs |

A listing by one provider adds +70 (Malicious on its own), each further listing +10. Being absent from every
list never lowers the score. `GET /api/health` shows which providers are enabled (never the keys).

## Reports and admin dashboard

**Scan report.** "Download report (PDF)" opens a print-ready page in the chosen language with the verdict,
every piece of evidence, the advice, the scan ID and the scoring/model versions; the browser's
"Save as PDF" turns it into a file. Printing is done by the browser on purpose: it lays out Hindi and
Telugu text correctly with no extra fonts or server dependencies.

**Admin dashboard** (`#admin`, only for accounts listed in `PHISHLENS_ADMIN_EMAILS`):
scans per day by verdict (with a table view), what people scan, accounts vs guests, average risk,
users and history opt-ins, which threat-intel providers are on, model/scoring versions and model drift (PSI).
It is built only from metadata: the scanned text, results, hashed IPs and which user ran a scan are never
returned. API: `GET /api/admin/overview?days=30`, `GET /api/admin/scans?limit=50`, `GET /api/admin/model/drift`.

## Testing and CI

| Check | Command | What it covers |
|---|---|---|
| Backend tests | `cd backend && python -m pytest -q` | detection rules, scoring policy, SSRF guard, accounts and privacy, email, threat intel (mocked), ML, translations, admin, hardening. No outside network calls. |
| Translations | `cd frontend && npm run check:i18n` | every interface string has Hindi and Telugu with the same `{placeholders}` |
| Lint and build | `npm run lint && npm run build` | |
| End-to-end | `cd frontend && npm run test:e2e` | a real browser against the production build and a throwaway backend database: scans of every kind, Unknown-never-Safe, languages, sign-up / history / delete account, admin access |

End-to-end tests use Playwright (a dev-only dependency). Locally they run in Microsoft Edge, which ships
with Windows, so no browser download is needed (set `E2E_CHANNEL=chrome` to use Chrome instead).
They start their own servers on ports 8100 and 5180 with live lookups switched off (`PHISHLENS_LIVE_CHECKS=0`).

GitHub Actions (`.github/workflows/ci.yml`) runs all of the above on every push and pull request,
plus `pip-audit` and `npm audit` for known vulnerabilities in dependencies.

**Hardening in place:** SSRF-safe fetching, upload and image-size caps, scan and sign-in rate limits,
cross-site write blocking (Origin check on top of SameSite cookies), HttpOnly session cookies,
security headers (CSP, frame denial, no-referrer, HSTS when served over HTTPS), request IDs, and an
access log that records only method, path, status and timing. Run uvicorn with `--no-access-log`
in production so client IPs are not logged either.

## Running with Docker (PostgreSQL)

```bash
cp .env.example .env          # then set POSTGRES_PASSWORD and PHISHLENS_SECRET_KEY (long random strings)
docker compose up -d --build --wait
# open http://localhost:8080
```

Three containers: **web** (nginx serving the built React app and forwarding `/api`), **backend**
(FastAPI, read-only filesystem, unprivileged user, no uvicorn access log) and **db** (PostgreSQL 17,
data in the `pgdata` volume). The database sits on an internal network with no route outside; only the
backend can reach the internet (threat intelligence, domain age, short-link expansion).

Database schema changes are Alembic migrations in `backend/migrations`, applied automatically at start-up
(SQLite in development, PostgreSQL in Docker). A database created before migrations existed is detected
and upgraded in place. After changing a model in `app/db.py`, create a migration with
`python -m alembic revision --autogenerate -m "what changed"`; a test fails if models and migrations differ.

The scan rate limiter keeps its counters in memory, so run one backend container (the default).
For HTTPS, put the site behind a TLS proxy and set `PHISHLENS_COOKIE_SECURE=1` and
`PHISHLENS_PUBLIC_ORIGIN=https://your-domain`. CI builds this stack and smoke-tests it on every push.
