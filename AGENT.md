# FraudGuard AI — Agent Build Log

**Project:** FraudGuard AI: Multi-Layered AI Fraud Transaction Detection Middleware
**Date built:** 2026-12-06
**Stack:** Python 3.14 (local dev) · Flask · SQLite (local ledger) · Netlify Functions (Node.js, production serverless) · Firestore (production datastore, Spark free tier) · AI analyst cascade — NVIDIA NIM → Groq → Gemini (all free tiers) · Tailwind CDN · Netlify static hosting

## Environment / Tooling Status

- [x] Python 3.14.10 available via `py` launcher (Windows). Note: bare `python` is a broken MS Store alias on this host — use `py`.
- [x] `pip install -r requirements.txt` executed with `py -m pip`.
- [x] No MCP servers / plugins / sub-agents required by the app. All tooling is stdlib + pip packages. Nothing requires manual IDE action beyond optionally filling `.env`.

## System Invariants

1. **Zero-PII boundary to the AI provider.** Raw Gmail addresses and UPI IDs are NEVER sent to any AI API (Groq or Gemini). `/stream-ai-report` accepts only `masked_id`, `risk_score`, and triggered rule flags. The Privacy Shield strips identity fields before any AI payload is built.
2. **Deterministic identity mapping.** A Gmail is normalized via `strip().lower()` and mapped to exactly one `fake_account_no` (`ACC-XXXX-XXXX`). Duplicate Gmails reuse the same account forever — no duplicate accounts.
3. **Deterministic 0–100 scoring over live features.** Every feature is computed
   from stored ledger rows at scan time — rolling `avg_spend`, real account age
   (from `created_at`), live BLOCKED counts (`account_flags`, `receiver_flags`),
   receiver reputation (first-seen/txn history per UPI), hourly velocity, and
   balance exposure. Fixed rule weights:
   - VALUE_SPIKE: `amount >= 10 × live avg_spend` → +35
   - NETWORK_LAYERING: `downstream_hops >= 4` → +35
   - RECEIVER_REPUTATION: `receiver_age_days < 7` OR `receiver_flags > 0` OR `account_flags >= 8` → +30
   - BALANCE_EXPOSURE: `amount > 50% of live balance` → +15
   - VELOCITY_ANOMALY: `>=3 transactions in last hour` → +10
   - Decision gate: `risk_score <= 40` → APPROVED instantly (funds deducted atomically, AI bypassed); `> 40` → BLOCKED (no deduction, account `past_flags` +1, AI forensic stream triggered). Account `risk_status` → FLAGGED at ≥5 past flags.
   - New accounts are seeded with a deterministic ~20–28 txn UPI history (seeded by gmail hash) so features are real data from the first scan.
4. **Atomic ledger writes.** All balance updates + `avg_spend` rolling updates + transaction inserts happen inside `BEGIN IMMEDIATE` SQLite transactions so concurrent clicks cannot corrupt state.
5. **Firebase is an optional mirror.** Firestore sync uses deterministic doc IDs (`sha256(normalized_gmail)`) for exact-match reads/writes. If credentials are absent, an in-memory fallback keeps local runs working — nothing ever hard-fails on missing Firebase config.
6. **Secrets stay server-side.** Local: `GEMINI_API_KEY`, `GROQ_API_KEY`, `NVIDIA_API_KEY`, `FIREBASE_*` in `.env`. Production: same keys as **Netlify environment variables** (Site settings → Environment variables), incl. `FIREBASE_SERVICE_ACCOUNT_JSON`. Never exposed to the browser bundle.

## Data Flow

```
Browser (netlify-frontend/index.html — auto-detects Netlify vs localhost)
   │  *.netlify.app → /.netlify/functions/* (Node.js serverless)
   │  localhost     → Flask app.py (SQLite + Firestore mirror)
   ▼
Netlify Functions (_lib.js + 4 handlers)
   ├── accounts/{sha256(gmail)}      → UID FG-XXXX-XXXX, balance, risk profile
   ├── transactions/{auto-id}        → masked_id TX-<uid-tail>-<hex>, score, status
   ├── Firestore runTransaction      → atomic balance/avg_spend/insert
   └── AI cascade NVIDIA→Groq→Gemini → zero-PII {masked_id, score, flags}
```

## Run / Test Commands

```bash
# install (Windows host: use py launcher)
py -m pip install -r requirements.txt

# configure
copy .env.example .env   # then set GROQ_API_KEY / NVIDIA_API_KEY / GEMINI_API_KEY —
                         # all free tiers; without any, deterministic fallback stream runs

# run
py app.py                # serves UI at http://127.0.0.1:5000

# smoke test
py -c "import app; c=app.app.test_client(); print(c.post('/account/init',json={'gmail':'a@b.com'}).get_json()['account']['fake_account_no'])"
```

## Build Checklist

```text
FraudGuard_AI/
├── AGENT.md            [x]
├── README.md           [x]
├── PROJECT_TREE.md     [x]
├── .env.example        [x]
├── requirements.txt    [x]
├── db.py               [x]
├── firebase_sync.py    [x]
├── app.py              [x]
├── templates/
│   └── index.html      [x]
├── netlify.toml        [x]
├── netlify-frontend/
│   └── index.html      [x]
└── netlify/functions/  [x]
    ├── package.json    [x]
    ├── _lib.js         [x]
    ├── account-init.js [x]
    ├── scan-transaction.js [x]
    ├── ai-report.js    [x]
    └── override-transaction.js [x]
```
