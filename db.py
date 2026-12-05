"""FraudGuard AI — SQLite ledger layer.

Invariants enforced here:
- Gmail normalization: strip().lower() before any lookup/insert.
- One fake_account_no per normalized Gmail, forever (UNIQUE constraints).
- All balance / avg_spend / transaction writes are atomic via BEGIN IMMEDIATE.
"""

import os
import random
import sqlite3
import threading
import time

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fraudguard.db")

_local = threading.local()
_write_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    gmail TEXT NOT NULL UNIQUE,
    fake_account_no TEXT NOT NULL UNIQUE,
    sim_upi TEXT NOT NULL,
    balance REAL NOT NULL DEFAULT 100000.00,
    avg_spend REAL NOT NULL DEFAULT 1200.00,
    downstream_hops INTEGER NOT NULL DEFAULT 1,
    account_age_days INTEGER NOT NULL DEFAULT 180,
    past_flags INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    masked_id TEXT NOT NULL UNIQUE,
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    sender_account_no TEXT NOT NULL,
    receiver_identifier TEXT NOT NULL,
    amount REAL NOT NULL,
    risk_score INTEGER NOT NULL,
    status TEXT NOT NULL,
    triggered_rules_json TEXT NOT NULL DEFAULT '[]',
    ai_summary TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tx_account ON transactions(account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tx_masked ON transactions(masked_id);
"""


def _conn():
    conn = getattr(_local, "conn", None)
    if conn is None:
        conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        _local.conn = conn
    return conn


def init_db():
    with _write_lock:
        conn = _conn()
        conn.executescript(SCHEMA)
        conn.commit()


def normalize_gmail(raw: str) -> str:
    return (raw or "").strip().lower()


def _gen_account_no() -> str:
    while True:
        no = f"ACC-{random.randint(1000, 9999)}-{random.randint(1000, 9999)}"
        if not _conn().execute("SELECT 1 FROM accounts WHERE fake_account_no=?", (no,)).fetchone():
            return no


def _row_to_account(row) -> dict:
    return {
        "id": row["id"],
        "gmail": row["gmail"],
        "fake_account_no": row["fake_account_no"],
        "sim_upi": row["sim_upi"],
        "balance": row["balance"],
        "avg_spend": row["avg_spend"],
        "downstream_hops": row["downstream_hops"],
        "account_age_days": row["account_age_days"],
        "past_flags": row["past_flags"],
        "created_at": row["created_at"],
    }


def get_or_create_account(gmail: str) -> dict:
    """Deterministic Gmail -> account mapping. Reuses existing account if present."""
    norm = normalize_gmail(gmail)
    if not norm or "@" not in norm:
        raise ValueError("A valid Gmail address is required.")
    conn = _conn()
    with _write_lock:
        row = conn.execute("SELECT * FROM accounts WHERE gmail=?", (norm,)).fetchone()
        if row:
            return _row_to_account(row)
        acc_no = _gen_account_no()
        digits = acc_no.replace("-", "").lower()  # e.g. acc-1234-5678 -> acc12345678
        sim_upi = f"{digits}@simupi"
        # Deterministic account age (90-360d) so created_at matches the seeded
        # history span — same gmail always yields the same age.
        import hashlib
        h = int(hashlib.sha256(norm.encode()).hexdigest()[:8], 16)
        age_days = 90 + (h % 271)
        created_ts = time.time() - age_days * 86400
        conn.execute(
            """INSERT INTO accounts
               (gmail, fake_account_no, sim_upi, balance, avg_spend,
                downstream_hops, account_age_days, past_flags, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (norm, acc_no, sim_upi, 100000.00, 1200.00, 1, age_days, 0, created_ts),
        )
        conn.commit()
        return _row_to_account(conn.execute("SELECT * FROM accounts WHERE gmail=?", (norm,)).fetchone())


def find_account(identifier: str):
    """Look up by normalized Gmail OR fake_account_no."""
    ident = (identifier or "").strip()
    conn = _conn()
    norm = normalize_gmail(ident)
    row = conn.execute("SELECT * FROM accounts WHERE gmail=?", (norm,)).fetchone()
    if not row:
        row = conn.execute("SELECT * FROM accounts WHERE fake_account_no=?", (ident.upper(),)).fetchone()
    return _row_to_account(row) if row else None


def get_account(account_id: int):
    row = _conn().execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    return _row_to_account(row) if row else None


def record_transaction(account_id: int, masked_id: str, sender_account_no: str,
                       receiver_identifier: str, amount: float, risk_score: int,
                       status: str, triggered_rules: list, ai_summary=None,
                       created_at: float = None) -> int:
    """Atomically record a transaction; on APPROVED also deduct balance and
    roll avg_spend forward. Uses BEGIN IMMEDIATE to serialize writers."""
    conn = _conn()
    import json
    with _write_lock:
        conn.execute("BEGIN IMMEDIATE")
        try:
            if status == "APPROVED":
                acct = conn.execute("SELECT balance, avg_spend FROM accounts WHERE id=?", (account_id,)).fetchone()
                approved_count = conn.execute(
                    "SELECT COUNT(*) c FROM transactions WHERE account_id=? AND status='APPROVED'",
                    (account_id,),
                ).fetchone()["c"]
                new_balance = acct["balance"] - amount
                new_avg = ((acct["avg_spend"] * approved_count) + amount) / (approved_count + 1)
                conn.execute(
                    "UPDATE accounts SET balance=?, avg_spend=? WHERE id=?",
                    (new_balance, new_avg, account_id),
                )
            else:
                # BLOCKED / OVERRIDDEN-source: live past_flags counter
                conn.execute(
                    "UPDATE accounts SET past_flags = past_flags + 1 WHERE id=?", (account_id,)
                )
            cur = conn.execute(
                """INSERT INTO transactions
                   (masked_id, account_id, sender_account_no, receiver_identifier,
                    amount, risk_score, status, triggered_rules_json, ai_summary, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (masked_id, account_id, sender_account_no, receiver_identifier,
                 amount, risk_score, status, json.dumps(triggered_rules), ai_summary,
                 created_at if created_at is not None else time.time()),
            )
            conn.execute("COMMIT")
            return cur.lastrowid
        except Exception:
            conn.execute("ROLLBACK")
            raise


def get_recent_transactions(account_id: int, limit: int = 15):
    rows = _conn().execute(
        "SELECT * FROM transactions WHERE account_id=? ORDER BY created_at DESC LIMIT ?",
        (account_id, limit),
    ).fetchall()
    import json
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["triggered_rules"] = json.loads(d.pop("triggered_rules_json") or "[]")
        except Exception:
            d["triggered_rules"] = []
        out.append(d)
    return out


def get_transaction_by_masked(masked_id: str):
    row = _conn().execute("SELECT * FROM transactions WHERE masked_id=?", (masked_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    import json
    try:
        d["triggered_rules"] = json.loads(d.pop("triggered_rules_json") or "[]")
    except Exception:
        d["triggered_rules"] = []
    return d


def override_transaction(masked_id: str) -> dict:
    """Bank-manager override: BLOCKED -> OVERRIDDEN."""
    conn = _conn()
    with _write_lock:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT * FROM transactions WHERE masked_id=?", (masked_id,)).fetchone()
            if not row:
                conn.execute("ROLLBACK")
                return {"ok": False, "error": "transaction_not_found"}
            if row["status"] != "BLOCKED":
                conn.execute("ROLLBACK")
                return {"ok": False, "error": f"cannot_override_{row['status'].lower()}"}
            conn.execute("UPDATE transactions SET status='OVERRIDDEN' WHERE masked_id=?", (masked_id,))
            # Apply the payment retroactively for ledger realism.
            acct = conn.execute("SELECT balance, avg_spend FROM accounts WHERE id=?", (row["account_id"],)).fetchone()
            approved_count = conn.execute(
                "SELECT COUNT(*) c FROM transactions WHERE account_id=? AND status='APPROVED'",
                (row["account_id"],),
            ).fetchone()["c"]
            amount = row["amount"]
            new_balance = acct["balance"] - amount
            new_avg = ((acct["avg_spend"] * approved_count) + amount) / (approved_count + 1)
            conn.execute("UPDATE accounts SET balance=?, avg_spend=? WHERE id=?",
                         (new_balance, new_avg, row["account_id"]))
            conn.execute("COMMIT")
            return {"ok": True, "masked_id": masked_id, "status": "OVERRIDDEN"}
        except Exception:
            conn.execute("ROLLBACK")
            raise


def blocked_count(account_id: int) -> int:
    return _conn().execute(
        "SELECT COUNT(*) c FROM transactions WHERE account_id=? AND status='BLOCKED'",
        (account_id,),
    ).fetchone()["c"]


def txns_since(account_id: int, since_ts: float) -> int:
    return _conn().execute(
        "SELECT COUNT(*) c FROM transactions WHERE account_id=? AND created_at>=?",
        (account_id, since_ts),
    ).fetchone()["c"]


def receiver_stats(receiver_identifier: str):
    """Live reputation of a receiver UPI: first_seen, txn count, blocked count."""
    if not receiver_identifier:
        return None
    rows = _conn().execute(
        "SELECT MIN(created_at) first_seen, COUNT(*) c, "
        "SUM(CASE WHEN status='BLOCKED' THEN 1 ELSE 0 END) b "
        "FROM transactions WHERE receiver_identifier=?",
        (receiver_identifier,),
    ).fetchone()
    if not rows["c"]:
        return None
    return {"first_seen": rows["first_seen"], "txn_count": rows["c"], "blocked": rows["b"] or 0}


def pseudo_receiver_age_days(receiver_identifier: str) -> int:
    """Deterministic stand-in age (days) for receivers never seen before —
    stable per receiver so repeat scans agree, not random per call."""
    import hashlib
    h = int(hashlib.sha256((receiver_identifier or "").encode()).hexdigest()[:8], 16)
    return 30 + (h % 330)


# ── UPI history simulation ──
# Seeds a deterministic synthetic transaction history for a brand-new account so
# every live feature (avg_spend, past_flags, receiver reputation, velocity) is
# computed from real stored rows. Same gmail → same history (seeded RNG).
SEED_RECEIVERS = [
    "udupi.store@okaxis", "croma.retail@okicici", "swiggy.instamart@ybl",
    "amazon.in@oksbi", "irctc.trains@okhdfcbank", "phonepe.merchant@pty",
    "netflix@pyms", "spotify@pyms", "uber.rides@okaxis", "zomato.food@ybl",
]
SEED_RISKY_RECEIVERS = [
    "prize.claim99@ybl", "crypto.doubler@wzrd", "kyc.update@micros",
    "lottery.win@paytm", "refund.agent@oksbi",
]


def txn_count(account_id: int) -> int:
    return _conn().execute(
        "SELECT COUNT(*) c FROM transactions WHERE account_id=?", (account_id,)
    ).fetchone()["c"]


def seed_history(account_id: int, gmail: str, fake_account_no: str) -> int:
    """Generate & persist ~30-45 backdated transactions. Returns rows written."""
    import hashlib
    import random

    acct = get_account(account_id)
    if not acct:
        return 0
    seed = int(hashlib.sha256(gmail.encode()).hexdigest()[:8], 16)
    rng = random.Random(seed)
    now = time.time()
    span = max(30, acct["account_age_days"]) * 86400
    n = rng.randint(20, 28)
    written = 0

    for _ in range(n):
        ts = now - rng.uniform(3700, span)  # keep everything >1h old → clean velocity
        risky = rng.random() < 0.06
        if risky:
            receiver = rng.choice(SEED_RISKY_RECEIVERS)
            amount = round(rng.uniform(8000, 60000), 2)
            status = "BLOCKED"
            score = rng.choice([70, 85, 100])
            flags = ["VALUE_SPIKE", "NETWORK_LAYERING", "RECEIVER_REPUTATION"][: rng.randint(1, 3)]
        else:
            receiver = rng.choice(SEED_RECEIVERS)
            amount = round(rng.triangular(100, 3200, 700), 2)
            if rng.random() < 0.04:  # occasional legit big purchase
                amount = round(rng.uniform(8000, 12000), 2)
            status = "APPROVED"
            score = rng.randint(0, 38)
            flags = []
        record_transaction(
            account_id=account_id,
            masked_id="TX_" + __import__("secrets").token_hex(2).upper(),
            sender_account_no=fake_account_no,
            receiver_identifier=receiver,
            amount=amount,
            risk_score=score,
            status=status,
            triggered_rules=flags,
            created_at=ts,
        )
        written += 1
    return written


def set_ai_summary(masked_id: str, summary: str):
    _conn().execute("UPDATE transactions SET ai_summary=? WHERE masked_id=?", (summary, masked_id))
    _conn().commit()


init_db()
