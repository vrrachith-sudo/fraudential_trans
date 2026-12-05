# FraudGuard_AI — Project Tree

```text
FraudGuard_AI/ [x]
├── AGENT.md [x]                    Build log: invariants, zero-PII boundary,
│                                   scoring rules, data flow, run/test commands
├── README.md [x]                   Setup guide: local Flask+SQLite+Gemini,
│                                   Firebase Spark tier, Netlify deploy
├── PROJECT_TREE.md [x]             This file
├── .env.example [x]                GEMINI_API_KEY / FIREBASE_PROJECT_ID /
│                                   FIREBASE_CREDENTIALS_PATH template
├── requirements.txt [x]            flask, google-genai, python-dotenv,
│                                   firebase-admin
├── db.py [x]                       SQLite ledger:
│   ├── init_db()                   schema: accounts + transactions, FKs, indexes
│   ├── normalize_gmail()           strip().lower() — deterministic identity
│   ├── get_or_create_account()     ACC-XXXX-XXXX + accXXXX@simupi, defaults
│   ├── find_account()              lookup by gmail OR fake_account_no
│   ├── record_transaction()        BEGIN IMMEDIATE atomic balance+avg_spend+insert
│   ├── override_transaction()      BLOCKED → OVERRIDDEN + retroactive debit
│   └── get_recent_transactions()   ledger feed for UI
├── firebase_sync.py [x]            Firestore mirror:
│   ├── _hash_gmail()               sha256(normalized gmail) = doc key
│   ├── sync_account()              upsert → 'firestore' | 'memory' fallback
│   ├── lookup_account_by_gmail()   exact-match read
│   └── backend_status()            'firestore' | 'memory-fallback'
├── app.py [x]                      Flask backend:
│   ├── POST /account/init          account profile + recent transactions
│   ├── POST /scan-transaction      masked_id + 0–100 rule engine + decision gate
│   ├── POST /stream-ai-report      SSE: AI analyst stream — Groq → NVIDIA NIM →
│   │                               Gemini AI Studio → offline fallback
│   │                               (masked_id+score+flags only — zero PII)
│   ├── POST /override-transaction  manager override for BLOCKED txns
│   └── GET  /api/status            health: Gemini? Firestore backend?
├── templates/
│   └── index.html [x]              Dual-screen UI:
│       ├── Top bar                  gmail init + 3 preset demo buttons + sync pill
│       ├── Left panel               smartphone UPI simulator (balance, receiver,
│       │                            amount, metadata drawer, pay, result screen)
│       └── Right panel              4-stage pipeline, privacy shield, risk meter,
│                                    rule breakdown, AI live terminal,
│                                    override button, account ledger table
├── netlify.toml [x]                 Netlify deploy config: publish netlify-frontend,
│                                    functions netlify/functions
├── netlify-frontend/
│   └── index.html [x]              Static frontend — auto-detects *.netlify.app
│                                    (serverless functions) vs localhost (Flask)
└── netlify/functions/ [x]          Production serverless backend (Node.js):
    ├── package.json                firebase-admin dependency
    ├── _lib.js                     Firestore data layer (accounts + transactions,
    │                              runTransaction atomicity), UID FG-XXXX-XXXX gen,
    │                              masked_id TX-<uid-tail>-<hex> gen, rule engine,
    │                              AI cascade NVIDIA→Groq→Gemini→offline
    ├── account-init.js             POST gmail → UID account + recent ledger
    ├── scan-transaction.js         POST payment → masked_id + score + decision
    ├── ai-report.js                POST {masked_id,score,flags} → forensic report
    └── override-transaction.js     POST masked_id → BLOCKED→OVERRIDDEN + debit
```

Runtime artifacts (auto-created, not source):
- `fraudguard.db` — SQLite ledger (created on first run)
- `.env` — local secrets (copy from `.env.example`)
