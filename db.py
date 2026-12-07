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
    balance REAL NOT NULL DEFAULT 10000.00,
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
CREATE TABLE IF NOT EXISTS uid_pool (
    uid TEXT PRIMARY KEY,
    gmail TEXT UNIQUE,
    claimed_at REAL
);
"""

POOL_SIZE = 50
INITIAL_BALANCE = 10000.00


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


def _gen_uid() -> str:
    import secrets
    import string
    alphabet = string.ascii_uppercase + string.digits
    while True:
        uid = "FG-" + "".join(secrets.choice(alphabet) for _ in range(4)) + "-" + \
              "".join(secrets.choice(alphabet) for _ in range(4))
        conn = _conn()
        if not conn.execute("SELECT 1 FROM uid_pool WHERE uid=?", (uid,)).fetchone() \
           and not conn.execute("SELECT 1 FROM accounts WHERE fake_account_no=?", (uid,)).fetchone():
            return uid


def _ensure_pool(conn):
    """Keep uid_pool topped up to POOL_SIZE unclaimed-or-claimed rows."""
    cnt = conn.execute("SELECT COUNT(*) c FROM uid_pool").fetchone()["c"]
    while cnt < POOL_SIZE:
        uid = _gen_uid()
        conn.execute("INSERT OR IGNORE INTO uid_pool (uid) VALUES (?)", (uid,))
        cnt += 1


def claim_uid(conn, norm: str, preferred: str = None) -> str:
    """Assign a pool UID to this gmail. Caller holds _write_lock.
    If `preferred` names a still-free pool UID, claim that one (slot-picker login);
    otherwise take the first free UID in sorted order."""
    _ensure_pool(conn)
    if preferred:
        pref = preferred.strip().upper()
        row = conn.execute(
            "SELECT uid FROM uid_pool WHERE uid=? AND gmail IS NULL", (pref,)
        ).fetchone()
        if row:
            conn.execute("UPDATE uid_pool SET gmail=?, claimed_at=? WHERE uid=?",
                         (norm, time.time(), pref))
            return pref
    row = conn.execute(
        "SELECT uid FROM uid_pool WHERE gmail IS NULL ORDER BY uid LIMIT 1"
    ).fetchone()
    if row is None:  # pool exhausted — mint a fresh UID and register it as taken
        uid = _gen_uid()
        conn.execute("INSERT INTO uid_pool (uid, gmail, claimed_at) VALUES (?,?,?)",
                     (uid, norm, time.time()))
        return uid
    conn.execute("UPDATE uid_pool SET gmail=?, claimed_at=? WHERE uid=?",
                 (norm, time.time(), row["uid"]))
    return row["uid"]


def list_pool() -> list:
    """All pool UIDs with claim status — powers the Admin Control view."""
    conn = _conn()
    _ensure_pool(conn)
    rows = conn.execute(
        "SELECT uid, gmail, claimed_at FROM uid_pool ORDER BY uid"
    ).fetchall()
    return [{"uid": r["uid"], "gmail": r["gmail"], "claimed": r["gmail"] is not None,
             "claimed_at": r["claimed_at"]} for r in rows]


def pool_stats() -> dict:
    rows = _conn().execute(
        "SELECT COUNT(*) total, SUM(CASE WHEN gmail IS NOT NULL THEN 1 ELSE 0 END) taken "
        "FROM uid_pool"
    ).fetchone()
    return {"total": rows["total"] or 0, "taken": rows["taken"] or 0,
            "free": (rows["total"] or 0) - (rows["taken"] or 0)}


def admin_accounts() -> dict:
    """Admin Control payload: every account + UID pool + aggregate stats."""
    conn = _conn()
    accs = conn.execute(
        """SELECT a.*, (SELECT COUNT(*) FROM transactions t WHERE t.account_id=a.id) tx_count,
                  (SELECT COUNT(*) FROM transactions t WHERE t.account_id=a.id AND t.status='BLOCKED') blocked_count
           FROM accounts a ORDER BY a.created_at DESC"""
    ).fetchall()
    return {
        "accounts": [dict(r) for r in accs],
        "pool": list_pool(),
        "pool_stats": pool_stats(),
        "totals": {
            "accounts": conn.execute("SELECT COUNT(*) c FROM accounts").fetchone()["c"],
            "transactions": conn.execute("SELECT COUNT(*) c FROM transactions").fetchone()["c"],
            "blocked": conn.execute("SELECT COUNT(*) c FROM transactions WHERE status='BLOCKED'").fetchone()["c"],
        },
    }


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


def get_or_create_account(gmail: str, preferred_uid: str = None) -> dict:
    """Deterministic Gmail -> account mapping. Reuses existing account if present."""
    norm = normalize_gmail(gmail)
    if not norm or "@" not in norm:
        raise ValueError("A valid Gmail address is required.")
    conn = _conn()
    with _write_lock:
        row = conn.execute("SELECT * FROM accounts WHERE gmail=?", (norm,)).fetchone()
        if row:
            return _row_to_account(row)
        uid = claim_uid(conn, norm, preferred_uid)
        import hashlib as _hl
        digits = "".join(str(int(c, 16) % 10) for c in _hl.sha256(uid.encode()).hexdigest()[:10])
        sim_upi = f"fg{digits}@simupi"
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
            (norm, uid, sim_upi, INITIAL_BALANCE, 1200.00, 1, age_days, 0, created_ts),
        )
        conn.commit()
        return _row_to_account(conn.execute("SELECT * FROM accounts WHERE gmail=?", (norm,)).fetchone())


def find_account(identifier: str):
    """Look up by normalized Gmail, fake_account_no/UID, or sim_upi."""
    ident = (identifier or "").strip()
    conn = _conn()
    norm = normalize_gmail(ident)
    row = conn.execute("SELECT * FROM accounts WHERE gmail=?", (norm,)).fetchone()
    if not row:
        row = conn.execute("SELECT * FROM accounts WHERE fake_account_no=?", (ident.upper(),)).fetchone()
    if not row:
        row = conn.execute("SELECT * FROM accounts WHERE sim_upi=?", (ident.lower(),)).fetchone()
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
                # P2P settlement: if the receiver is a registered account UPI,
                # credit their balance in the same atomic transaction.
                recv = conn.execute(
                    "SELECT id, balance FROM accounts WHERE sim_upi=? AND id!=?",
                    (receiver_identifier.strip().lower(), account_id),
                ).fetchone()
                if recv:
                    conn.execute(
                        "UPDATE accounts SET balance=balance+? WHERE id=?",
                        (amount, recv["id"]),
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


def get_all_transactions(account_id: int):
    """Full ledger for the Transaction History view (newest first)."""
    rows = _conn().execute(
        "SELECT * FROM transactions WHERE account_id=? ORDER BY created_at DESC",
        (account_id,),
    ).fetchall()
    import json
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["triggered_rules"] = json.loads(d.pop("triggered_rules_json") or "[]")
        except Exception:
            d["triggered_rules"] = []
        # Ensure sender_account_no is present for frontend display
        if "sender_account_no" not in d:
            d["sender_account_no"] = d.get("fake_account_no", "")
        out.append(d)
    return out


def get_transactions_by_receiver(receiver_upi: str):
    """Get all transactions where this UPI is the receiver (for P2P received view)."""
    rows = _conn().execute(
        "SELECT * FROM transactions WHERE receiver_identifier=? ORDER BY created_at DESC",
        (receiver_upi,),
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
            recv = conn.execute(
                "SELECT id FROM accounts WHERE sim_upi=? AND id!=?",
                ((row["receiver_identifier"] or "").strip().lower(), row["account_id"]),
            ).fetchone()
            if recv:
                conn.execute("UPDATE accounts SET balance=balance+? WHERE id=?",
                             (row["amount"], recv["id"]))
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
    n = rng.randint(10, 14)
    written = 0

    for _ in range(n):
        ts = now - rng.uniform(3700, span)  # keep everything >1h old → clean velocity
        risky = rng.random() < 0.06
        if risky:
            receiver = rng.choice(SEED_RISKY_RECEIVERS)
            amount = round(rng.uniform(5000, 25000), 2)
            status = "BLOCKED"
            score = rng.choice([70, 85, 100])
            flags = ["VALUE_SPIKE", "NETWORK_LAYERING", "RECEIVER_REPUTATION"][: rng.randint(1, 3)]
        else:
            receiver = rng.choice(SEED_RECEIVERS)
            amount = round(rng.triangular(50, 900, 180), 2)
            if rng.random() < 0.04:  # occasional legit big purchase
                amount = round(rng.uniform(1200, 3000), 2)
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


def export_sql() -> str:
    """Portable SQL dump of accounts + transactions + uid_pool (backup/restore)."""
    conn = _conn()
    out = ["-- FraudGuard AI backup", "PRAGMA foreign_keys=OFF;", "BEGIN TRANSACTION;"]
    for table in ("accounts", "transactions", "uid_pool"):
        cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})")]
        rows = conn.execute(f"SELECT * FROM {table}").fetchall()
        out.append(f"DELETE FROM {table};")
        for r in rows:
            vals = ", ".join(
                "NULL" if r[c] is None else
                ("'" + str(r[c]).replace("'", "''") + "'" if isinstance(r[c], str) else str(r[c]))
                for c in cols
            )
            out.append(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({vals});")
    out.append("COMMIT;")
    return "\n".join(out) + "\n"


def set_ai_summary(masked_id: str, summary: str):
    _conn().execute("UPDATE transactions SET ai_summary=? WHERE masked_id=?", (summary, masked_id))
    _conn().commit()


init_db()
