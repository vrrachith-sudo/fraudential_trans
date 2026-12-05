"""FraudGuard AI — Firebase Firestore mirror (Spark free tier compatible).

- Deterministic document key: sha256(normalized_gmail) -> exact-match reads/writes
  (minimal Spark quota usage: 1 read + 1 write per sync).
- Clean in-memory fallback when FIREBASE_PROJECT_ID / credentials are absent,
  so local runs never fail.
"""

import hashlib
import os
import threading
import time

_firestore = None
_init_attempted = False
_lock = threading.Lock()
_fallback_store = {}  # gmail_hash -> account dict (in-memory mode)


def _hash_gmail(gmail: str) -> str:
    return hashlib.sha256(gmail.strip().lower().encode()).hexdigest()


def _try_init_firestore():
    """Lazy-init firebase_admin. Returns True if Firestore is usable."""
    global _firestore, _init_attempted
    if _init_attempted:
        return _firestore is not None
    _init_attempted = True
    try:
        project_id = os.environ.get("FIREBASE_PROJECT_ID", "").strip()
        cred_path = os.environ.get("FIREBASE_CREDENTIALS_PATH", "").strip()
        if not project_id:
            return False
        import firebase_admin
        from firebase_admin import credentials, firestore

        if not firebase_admin._apps:
            if cred_path and os.path.exists(cred_path):
                cred = credentials.Certificate(cred_path)
            else:
                # Application Default Credentials (gcloud auth application-default login)
                cred = credentials.ApplicationDefault()
            firebase_admin.initialize_app(cred, {"projectId": project_id})
        _firestore = firestore.client()
        return True
    except Exception:
        _firestore = None
        return False


def sync_account(account: dict) -> dict:
    """Upsert an account profile to Firestore (or in-memory fallback).
    Returns {'backend': 'firestore'|'memory', 'doc_id': ...}."""
    gmail_hash = _hash_gmail(account["gmail"])
    payload = {
        "gmail_hash": gmail_hash,
        "fake_account_no": account["fake_account_no"],
        "sim_upi": account["sim_upi"],
        "balance": account["balance"],
        "avg_spend": account["avg_spend"],
        "downstream_hops": account["downstream_hops"],
        "account_age_days": account["account_age_days"],
        "past_flags": account["past_flags"],
        "synced_at": time.time(),
    }
    with _lock:
        if _try_init_firestore():
            try:
                _firestore.collection("accounts").document(gmail_hash).set(payload)
                return {"backend": "firestore", "doc_id": gmail_hash}
            except Exception:
                pass  # fall through to memory on transient errors
        _fallback_store[gmail_hash] = payload
        return {"backend": "memory", "doc_id": gmail_hash}


def lookup_account_by_gmail(gmail: str):
    """Exact-match read by deterministic doc id. Returns payload or None."""
    gmail_hash = _hash_gmail(gmail)
    with _lock:
        if _try_init_firestore():
            try:
                doc = _firestore.collection("accounts").document(gmail_hash).get()
                if doc.exists:
                    return doc.to_dict()
                return None
            except Exception:
                pass
        return _fallback_store.get(gmail_hash)


def backend_status() -> str:
    """Human-readable sync backend for the UI status pill."""
    with _lock:
        return "firestore" if _try_init_firestore() else "memory-fallback"
