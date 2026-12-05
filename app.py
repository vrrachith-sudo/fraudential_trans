"""FraudGuard AI — Flask middleware: account init, deterministic rule engine,
masked transaction scanning, and live Gemini thinking-stream reports.

Privacy invariant: /stream-ai-report accepts ONLY masked_id, risk_score and
triggered rule flags. No Gmail, UPI ID, or account number ever reaches Gemini.
"""

import json
import os
import secrets
import time

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, render_template, request, stream_with_context

import db
import firebase_sync

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

app = Flask(__name__)

GEMINI_MODEL = "gemini-2.5-flash"
# Ordered model candidates per provider — best first; the streamer tries each
# until one accepts the request ("best available" auto-selection).
NVIDIA_URL = "https://integrate.api.nvidia.com/v1/chat/completions"  # free credits: build.nvidia.com
NVIDIA_MODELS = [
    "meta/llama-3.3-70b-instruct",
    "meta/llama-3.1-405b-instruct",
    "deepseek-ai/deepseek-r1",
]
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"  # free tier: console.groq.com
GROQ_MODELS = [
    "llama-3.3-70b-versatile",
    "openai/gpt-oss-120b",
    "llama-3.1-8b-instant",
]
GEMINI_MODELS = ["gemini-2.5-flash", "gemini-2.0-flash"]  # AI Studio free tier
# Failover cascade order (user-specified): NVIDIA → Groq → Gemini → offline.
PROVIDER_CHAIN = ["nvidia", "groq", "gemini"]
DECISION_THRESHOLD = 40


def _env_key(name: str) -> str:
    v = os.environ.get(name, "").strip()
    return "" if v.startswith("your_") else v


def _provider_configured(name: str) -> bool:
    key_name = {"nvidia": "NVIDIA_API_KEY", "groq": "GROQ_API_KEY", "gemini": "GEMINI_API_KEY"}[name]
    return bool(_env_key(key_name))


def ai_chain() -> list:
    """Configured providers in failover order (nvidia → groq → gemini)."""
    return [p for p in PROVIDER_CHAIN if _provider_configured(p)]


def ai_provider() -> str:
    """First configured provider in the cascade, or 'offline'."""
    chain = ai_chain()
    return chain[0] if chain else "offline"

RULES = [
    ("VALUE_SPIKE", "+35: amount >= 10x avg_spend", 35),
    ("NETWORK_LAYERING", "+35: downstream_hops >= 4", 35),
    ("RECEIVER_REPUTATION", "+30: receiver_age_days < 7 OR past_flags > 0", 30),
]


def evaluate_rules(amount: float, avg_spend: float, hops: int, receiver_age_days: int, past_flags: int):
    """Deterministic 0-100 scoring. Returns (score, triggered_flags)."""
    score = 0
    flags = []
    if amount >= 10 * avg_spend:
        score += 35
        flags.append("VALUE_SPIKE")
    if hops >= 4:
        score += 35
        flags.append("NETWORK_LAYERING")
    if receiver_age_days < 7 or past_flags > 0:
        score += 30
        flags.append("RECEIVER_REPUTATION")
    return min(score, 100), flags


def _gen_masked_id() -> str:
    return "TX_" + secrets.token_hex(2).upper()


def _account_payload(account: dict, backend: str = None) -> dict:
    return {
        "gmail": account["gmail"],
        "fake_account_no": account["fake_account_no"],
        "sim_upi": account["sim_upi"],
        "balance": round(account["balance"], 2),
        "avg_spend": round(account["avg_spend"], 2),
        "downstream_hops": account["downstream_hops"],
        "account_age_days": account["account_age_days"],
        "past_flags": account["past_flags"],
        "sync_backend": backend or firebase_sync.backend_status(),
    }


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/status")
def api_status():
    chain = ai_chain()
    preferred = {"nvidia": NVIDIA_MODELS[0], "groq": GROQ_MODELS[0], "gemini": GEMINI_MODELS[0]}
    return jsonify({
        "ok": True,
        "ai_provider": chain[0] if chain else "offline",
        "ai_chain": chain,
        "ai_model": preferred.get(chain[0]) if chain else None,
        "firebase_backend": firebase_sync.backend_status(),
    })


@app.post("/account/init")
def account_init():
    data = request.get_json(force=True, silent=True) or {}
    gmail = data.get("gmail", "")
    try:
        account = db.get_or_create_account(gmail)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    sync = firebase_sync.sync_account(account)
    fresh = db.get_account(account["id"])  # reload post-sync
    return jsonify({
        "ok": True,
        "account": _account_payload(fresh, sync["backend"]),
        "recent_transactions": db.get_recent_transactions(fresh["id"]),
    })


@app.post("/scan-transaction")
def scan_transaction():
    t0 = time.time()
    data = request.get_json(force=True, silent=True) or {}

    sender = data.get("sender_gmail") or data.get("fake_account_no") or ""
    account = db.find_account(sender)
    if not account:
        return jsonify({"ok": False, "error": "account_not_found — init an account first"}), 404

    try:
        amount = float(data.get("amount", 0))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "invalid_amount"}), 400
    if amount <= 0:
        return jsonify({"ok": False, "error": "amount_must_be_positive"}), 400

    # Simulation metadata may override account profile for demo scenarios.
    avg_spend = float(data.get("avg_spend", account["avg_spend"]))
    hops = int(data.get("downstream_hops", account["downstream_hops"]))
    receiver_age = int(data.get("receiver_age_days", account["account_age_days"]))
    past_flags = int(data.get("past_flags", account["past_flags"]))
    receiver_upi = (data.get("receiver_upi") or "").strip()

    risk_score, flags = evaluate_rules(amount, avg_spend, hops, receiver_age, past_flags)
    status = "APPROVED" if risk_score <= DECISION_THRESHOLD else "BLOCKED"
    masked_id = _gen_masked_id()

    db.record_transaction(
        account_id=account["id"],
        masked_id=masked_id,
        sender_account_no=account["fake_account_no"],
        receiver_identifier=receiver_upi,
        amount=amount,
        risk_score=risk_score,
        status=status,
        triggered_rules=flags,
    )

    if status == "APPROVED":
        firebase_sync.sync_account(db.get_account(account["id"]))

    fresh = db.get_account(account["id"])
    return jsonify({
        "ok": True,
        "masked_id": masked_id,
        "status": status,
        "risk_score": risk_score,
        "flags": flags,
        "rules": [{"code": c, "desc": d, "points": p} for c, d, p in RULES],
        "ai_bypassed": status == "APPROVED",
        "sender": {
            "gmail": account["gmail"],
            "fake_account_no": account["fake_account_no"],
            "sim_upi": account["sim_upi"],
        },
        "receiver_upi": receiver_upi,
        "amount": amount,
        "eval_time_ms": round((time.time() - t0) * 1000, 2),
        "account": _account_payload(fresh),
        "recent_transactions": db.get_recent_transactions(account["id"], limit=8),
        "sync_backend": firebase_sync.backend_status(),
    })


def _sse(payload: dict) -> str:
    return "data: " + json.dumps(payload) + "\n\n"


def _build_prompt(masked_id: str, risk_score: int, flags: list) -> str:
    return (
        "You are an autonomous bank cyber-analyst for FraudGuard AI middleware.\n"
        f"A transaction {masked_id} scored {risk_score}/100 risk and triggered rules: {', '.join(flags) if flags else 'none'}.\n"
        "Write a concise forensic report with EXACTLY two sections:\n"
        "FORENSIC DEDUCTION: one sharp sentence connecting the triggered flags.\n"
        "RECOMMENDED ACTION: two concise sentences recommending account freeze and compliance escalation.\n"
        "Do not include any personal data — you only know the masked ID and score."
    )


def _fallback_text(masked_id: str, risk_score: int, flags: list, reason: str = "") -> str:
    return (
        f"FORENSIC DEDUCTION: Transaction {masked_id} scored {risk_score}/100 with flags "
        f"{', '.join(flags) if flags else 'none'}{(' — ' + reason) if reason else ''} indicating "
        "coordinated mule-account behavior.\n\n"
        "RECOMMENDED ACTION: Freeze the sender account immediately and preserve transaction logs. "
        "Escalate to the financial crime compliance team for SAR filing within 24 hours."
    )


def _fallback_stream(text: str, provider: str = "offline"):
    """Word-by-word SSE stream used when no AI provider is reachable."""
    yield _sse({"type": "thought", "text": f"[{provider}-analyst] AI provider unavailable — running deterministic fallback analysis."})
    for w in text.split(" "):
        yield _sse({"type": "answer", "text": w + " "})
        time.sleep(0.03)
    yield _sse({"type": "done"})


def _openai_stream(masked_id: str, risk_score: int, flags: list,
                   url: str, models: list, api_key: str, provider: str):
    """OpenAI-compatible SSE streamer with per-provider model failover.

    Tries each candidate model in order; the first that streams an answer wins.
    Returns True (via generator return) when an answer was delivered — the
    caller then stops the cascade. Returns False to trigger the next provider.
    """
    import requests

    prompt = _build_prompt(masked_id, risk_score, flags)
    answer_started = False
    full_answer = []
    for model in models:
        try:
            yield _sse({"type": "thought", "text": f"[{provider}-analyst] trying {model} for masked txn {masked_id} (score {risk_score})…"})
            resp = requests.post(
                url,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json={
                    "model": model,
                    "temperature": 0.2,
                    "stream": True,
                    "messages": [{"role": "user", "content": prompt}],
                },
                stream=True, timeout=45,
            )
            resp.raise_for_status()
            for line in resp.iter_lines(decode_unicode=True):
                if not line or not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if payload == "[DONE]":
                    break
                try:
                    delta = json.loads(payload)["choices"][0]["delta"].get("content") or ""
                except Exception:
                    continue
                if delta:
                    answer_started = True
                    full_answer.append(delta)
                    yield _sse({"type": "answer", "text": delta})
            resp.close()
            if answer_started:
                break
        except Exception as e:
            yield _sse({"type": "thought", "text": f"[{provider}-analyst] {model} failed ({type(e).__name__}) — trying next option."})
    if answer_started:
        try:
            db.set_ai_summary(masked_id, "".join(full_answer)[:2000])
        except Exception:
            pass
        yield _sse({"type": "done"})
        return True
    return False


def _gemini_stream(masked_id: str, risk_score: int, flags: list):
    """Gemini stream with model failover. Returns True if an answer was delivered."""
    try:
        from google import genai
        from google.genai import types
    except Exception:
        return False
    client = genai.Client(api_key=_env_key("GEMINI_API_KEY"))
    prompt = _build_prompt(masked_id, risk_score, flags)
    for model in GEMINI_MODELS:
        answer_started = False
        full_answer = []
        try:
            yield _sse({"type": "thought", "text": f"[gemini-analyst] trying {model} for masked txn {masked_id} (score {risk_score})…"})
            config = types.GenerateContentConfig(
                thinking_config=types.ThinkingConfig(include_thoughts=True, thinking_budget=512),
                temperature=0.2,
            )
            for chunk in client.models.generate_content_stream(
                model=model, contents=prompt, config=config
            ):
                candidates = getattr(chunk, "candidates", None) or []
                if not candidates:
                    continue
                content = getattr(candidates[0], "content", None)
                for part in getattr(content, "parts", None) or []:
                    text = getattr(part, "text", "") or ""
                    if not text:
                        continue
                    if getattr(part, "thought", False):
                        yield _sse({"type": "thought", "text": text})
                    else:
                        answer_started = True
                        full_answer.append(text)
                        yield _sse({"type": "answer", "text": text})
            if answer_started:
                try:
                    db.set_ai_summary(masked_id, "".join(full_answer)[:2000])
                except Exception:
                    pass
                yield _sse({"type": "done"})
                return True
            yield _sse({"type": "thought", "text": f"[gemini-analyst] {model} produced no answer — trying next option."})
        except Exception as e:
            yield _sse({"type": "thought", "text": f"[gemini-analyst] {model} failed ({type(e).__name__}) — trying next option."})
    return False


def _provider_stream(name: str, masked_id: str, risk_score: int, flags: list):
    """Dispatch to a provider's streaming generator (returns bool via yield-from)."""
    if name == "nvidia":
        return (yield from _openai_stream(masked_id, risk_score, flags,
                                          NVIDIA_URL, NVIDIA_MODELS, _env_key("NVIDIA_API_KEY"), "nvidia"))
    if name == "groq":
        return (yield from _openai_stream(masked_id, risk_score, flags,
                                          GROQ_URL, GROQ_MODELS, _env_key("GROQ_API_KEY"), "groq"))
    if name == "gemini":
        return (yield from _gemini_stream(masked_id, risk_score, flags))
    return False


def _ai_stream(masked_id: str, risk_score: int, flags: list):
    """Failover cascade: NVIDIA → Groq → Gemini → deterministic offline fallback."""
    for provider in ai_chain():
        ok = yield from _provider_stream(provider, masked_id, risk_score, flags)
        if ok:
            return
        yield _sse({"type": "thought", "text": f"[middleware] {provider} exhausted — failing over to next provider."})
    yield from _fallback_stream(_fallback_text(masked_id, risk_score, flags, "all AI providers unreachable"))


@app.post("/stream-ai-report")
def stream_ai_report():
    """SSE endpoint. Accepts ONLY masked_id, risk_score, flags — zero PII."""
    data = request.get_json(force=True, silent=True) or {}
    masked_id = (data.get("masked_id") or "").strip()
    try:
        risk_score = int(data.get("risk_score", 0))
    except (TypeError, ValueError):
        risk_score = 0
    flags = data.get("flags") or []
    if not masked_id:
        return jsonify({"ok": False, "error": "masked_id_required"}), 400

    tx = db.get_transaction_by_masked(masked_id)
    if tx and tx["status"] == "APPROVED":
        return jsonify({"ok": False, "error": "transaction_not_blocked"}), 400

    return Response(
        stream_with_context(_ai_stream(masked_id, risk_score, flags)),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/override-transaction")
def override_transaction():
    data = request.get_json(force=True, silent=True) or {}
    masked_id = (data.get("masked_id") or "").strip()
    result = db.override_transaction(masked_id)
    if not result.get("ok"):
        return jsonify(result), 400
    # re-sync account balance to Firebase mirror
    tx = db.get_transaction_by_masked(masked_id)
    if tx:
        acct = db.get_account(tx["account_id"])
        if acct:
            firebase_sync.sync_account(acct)
    return jsonify({**result, "ok": True})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
