# FraudGuard AI — Multi-Layered AI Fraud Transaction Detection Middleware

A full-stack prototype that sits between a customer UPI app and the bank ledger:
identity resolution → privacy masking → deterministic 0–100 rule engine →
decision gate → live AI forensic report stream (Groq / Gemini, free tiers) for
blocked payments.

## Architecture

```
┌─────────────────────┐        ┌──────────────────────────────────────────┐
│  Customer UPI Sim   │        │        Flask Middleware (app.py)         │
│  (templates/index)  │──POST──►  /account/init      → db.py + firebase   │
│                     │        │  /scan-transaction  → rule engine       │
│                     │◄─SSE────│  /stream-ai-report  → Gemini thinking   │
│                     │        │  /override-transaction → manager demo   │
└─────────────────────┘        └──────────────┬───────────────────────────┘
                                              │
                     ┌────────────────────────┼────────────────────┐
                     ▼                        ▼                    ▼
               SQLite ledger            Firestore (Spark)    AI analyst (free tier)
               fraudguard.db            accounts/{sha256}     Groq llama-3.3-70b →
                                                           Gemini 2.5 Flash → fallback
                                                           (zero-PII payload)
```

## Quick Start (local: Flask + SQLite + free AI API)

```bash
# 1. Install dependencies (Windows: use `py` launcher)
py -m pip install -r requirements.txt

# 2. Configure secrets (backend only — never shipped to frontend)
copy .env.example .env
# pick ONE free AI key (see "Free AI API keys" below), e.g.:
#   GROQ_API_KEY=gsk_...        ← recommended, fastest free tier
#   NVIDIA_API_KEY=nvapi-...    ← generous free credits (build.nvidia.com)
# or GEMINI_API_KEY=...         ← Google AI Studio free tier
# without either, a deterministic word-by-word fallback stream is used — demo still works

# 3. Run
py app.py
# → http://127.0.0.1:5000  (dual-screen demo UI)
```

### Free AI API keys (no payment required)

The middleware runs a **failover cascade — NVIDIA → Groq → Gemini → offline fallback**. Each provider tries its candidate models best-first and automatically falls through on any error (bad key, rate limit, model unavailable, network failure). The first provider that streams a complete answer wins; every attempt is visible as a `thought` event in the terminal.

| Provider | Free tier | Where to get a key | Model used |
|---|---|---|---|
| **NVIDIA NIM** (first in cascade) | Generous free API credits for prototyping | <https://build.nvidia.com> → sign in → API Keys | tries `meta/llama-3.3-70b-instruct` → `meta/llama-3.1-405b-instruct` → `deepseek-ai/deepseek-r1` |
| **Groq** | ~30 req/min, 14.4k req/day | <https://console.groq.com/keys> | tries `llama-3.3-70b-versatile` → `openai/gpt-oss-120b` → `llama-3.1-8b-instant` |
| **Gemini** | Free tier via AI Studio (no billing account needed) | <https://aistudio.google.com/apikey> | tries `gemini-2.5-flash` (with `thinking_config`, thoughts streamed) → `gemini-2.0-flash` |
| Offline fallback | — | none | deterministic word-by-word forensic template |

Both providers receive **only** `{masked_id, risk_score, flags}` — the Privacy Shield strips all PII before any prompt is built.

Endpoints (all JSON except SSE):

| Endpoint | Purpose |
|---|---|
| `POST /account/init` | `{gmail}` → deterministic fake account (`ACC-XXXX-XXXX`, `accXXXX@simupi`) + recent ledger |
| `POST /scan-transaction` | `{sender_gmail|fake_account_no, receiver_upi, amount, avg_spend?, downstream_hops?, receiver_age_days?, past_flags?}` → `{masked_id, risk_score, status, flags, ...}` |
| `POST /stream-ai-report` | `{masked_id, risk_score, flags}` → SSE `thought`/`answer`/`done` events via NVIDIA → Groq → Gemini → offline fallback (auto model selection per provider). **Zero PII.** |
| `POST /override-transaction` | `{masked_id}` → BLOCKED → OVERRIDDEN, funds released |
| `GET /api/status` | backend health: Gemini configured?, Firestore or memory fallback |

### Scoring rules (deterministic 0–100)

| Rule | Condition | Points |
|---|---|---|
| VALUE_SPIKE | `amount >= 10 × avg_spend` | +35 |
| NETWORK_LAYERING | `downstream_hops >= 4` | +35 |
| RECEIVER_REPUTATION | `receiver_age_days < 7` OR `past_flags > 0` | +30 |

`score ≤ 40` → **APPROVED** (balance deducted atomically, rolling `avg_spend` updated, Gemini skipped).
`score > 40` → **BLOCKED** (no deduction, Gemini forensic stream triggered).

### Demo presets (top bar)

1. **Normal UPI ₹250** → `udupi.store@okaxis` → score 0 → Approved
2. **Big Legit ₹15,000** → `croma.retail@okicici` → score 35 → Approved (spike only)
3. **Mule Scam ₹45,000** → `prize.claim99@ybl`, hops 6, age 2d, flags 3 → score 100 → Blocked + live AI stream + Manager Override button

## Firebase Spark (free tier) setup — optional

Firestore mirrors account profiles to collection `accounts` with document ID =
`sha256(normalized_gmail)` — one exact-match read/write per sync, well within
Spark limits (1 GiB storage, 50k reads/day, 20k writes/day, **no Cloud Functions**).

1. Create a project at <https://console.firebase.google.com> → add **Firestore Database** (production mode, region closest to you).
2. Project Settings → **Service Accounts** → *Generate new private key* → save JSON somewhere safe.
3. Authenticate locally once: `gcloud auth application-default login` (or point `FIREBASE_CREDENTIALS_PATH` at the JSON).
4. Fill `.env`:

```env
FIREBASE_PROJECT_ID=your-project-id
FIREBASE_CREDENTIALS_PATH=C:/path/to/serviceAccountKey.json   # optional if using ADC
```

Without these vars the app silently uses an in-memory fallback — nothing breaks.
Security note: the backend stores only `gmail_hash` (SHA-256) in Firestore, not raw Gmail.

## Production deploy: GitHub → Netlify (live, serverless)

The repo is deploy-ready: `netlify.toml` publishes `netlify-frontend/` and bundles
`netlify/functions/` as serverless functions. Push to GitHub, import the repo in
Netlify — auto-deploy picks it up, no build step needed.

**Architecture on Netlify:** the browser never talks to Flask. All API calls go
to same-origin Netlify Functions (`/.netlify/functions/*`), which hold the AI keys
and write to **Firestore** (the production system of record — SQLite is local-dev
only since serverless functions have no persistent disk).

### Netlify environment variables (Site settings → Environment variables)

| Variable | Required | Value |
|---|---|---|
| `FIREBASE_API_KEY` | for persistence | `AIzaSy...` — Firebase web config (public by design, protected by Security Rules) |
| `FIREBASE_PROJECT_ID` | for persistence | `cleancredit-live` |
| `FIREBASE_APP_ID` | for persistence | `1:962355896597:web:f39dcd3c2b6ccd9790091c` |
| `FIREBASE_AUTH_DOMAIN` | optional | `cleancredit-live.firebaseapp.com` (auto-derived if omitted) |
| `FIREBASE_SERVICE_ACCOUNT_JSON` | optional alternative | Full Admin SDK service-account JSON — preferred if you have it |
| `NVIDIA_API_KEY` | one AI key recommended | Free credits — build.nvidia.com |
| `GROQ_API_KEY` | optional | Free tier — console.groq.com |
| `GEMINI_API_KEY` | optional | Free tier — aistudio.google.com |

Firestore is live on project **`cleancredit-live`** (DB `asia-south2`, Spark free
tier, rules deployed via `firebase.json`/`firestore.rules` — open read/write for
the prototype; tighten before real use).

AI cascade order: **NVIDIA → Groq → Gemini → offline fallback**, each trying its
candidate models best-first. The frontend auto-detects `*.netlify.app` and uses
functions; on `localhost` it uses the Flask backend instead — same UI, same API
shapes.

### Data model (Firestore)

- `accounts/{sha256(gmail)}` → `{ gmail, uid: "FG-XXXX-XXXX", sim_upi, balance,
  avg_spend, downstream_hops, account_age_days, past_flags, tx_count }`
- `transactions/{auto-id}` → `{ masked_id: "TX-<uid-tail>-<hex>", uid, amount,
  risk_score, status, flags, receiver_upi, created_at }` — globally unique IDs,
  derived from and longer than the account UID.

Balance debits + `avg_spend` rolls + transaction inserts run inside Firestore
`runTransaction` — same atomicity guarantee as the SQLite `BEGIN IMMEDIATE` path.

### Local alternative

Serve `netlify-frontend/index.html` any other way (or open it locally) and it
auto-falls back to `http://127.0.0.1:5000` Flask + SQLite + Firestore mirror.

## Privacy & security boundaries

- The AI provider (Groq/NVIDIA/Gemini) receives **only** `{masked_id, risk_score, flags}` — raw Gmail and UPI IDs are stripped before any AI payload is built (`app.py::_build_prompt`).
- `GEMINI_API_KEY`, `FIREBASE_PROJECT_ID`, `FIREBASE_CREDENTIALS_PATH` live in backend `.env` only.
- SQLite writes (balance debit + `avg_spend` roll + transaction insert) run inside `BEGIN IMMEDIATE` transactions — safe against rapid/concurrent clicks.
- Account identity is deterministic: `gmail.strip().lower()` → one `ACC-XXXX-XXXX` forever.

## Project tree

```text
FraudGuard_AI/
├── AGENT.md               build log, invariants, run commands
├── README.md              this file
├── PROJECT_TREE.md        annotated file map
├── .env.example           GEMINI_API_KEY / FIREBASE_* template
├── requirements.txt       flask, google-genai, python-dotenv, firebase-admin
├── db.py                  SQLite ledger + deterministic account mapping
├── firebase_sync.py       Firestore mirror + in-memory fallback
├── app.py                 Flask API + Gemini SSE stream
├── templates/
│   └── index.html         dual-screen demo UI (served by Flask)
└── netlify-frontend/
    └── index.html         static Netlify frontend (API_BASE configurable)
```

## Verification performed

- `py -m pip install -r requirements.txt` — all packages installed on Python 3.14.
- Flask test client: init → dedup check → approved (₹250, balance 100000→99750, avg rolled) → blocked (score 100, balance unchanged) → SSE stream (thought/answer/done events) → override (OVERRIDDEN, balance released).
- Live server smoke test: `GET /` serves UI, `GET /api/status` reports `memory-fallback` backend and `offline` AI provider.
