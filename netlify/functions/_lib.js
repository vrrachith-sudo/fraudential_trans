// FraudGuard AI — shared backend library for Netlify Functions.
// Firestore is the system of record in production (SQLite is local-dev only).
// AI provider cascade: NVIDIA → Groq → Gemini → deterministic offline fallback.
// All AI calls happen server-side; keys live in Netlify env vars, never in the browser.

const crypto = require('crypto');

// ── Firestore (lazy init; graceful in-memory fallback if unconfigured) ──
let _db = null;
let _fbTried = false;
const _mem = { accounts: new Map(), txns: new Map() }; // gmailHash -> account, maskedId -> txn

function getDb() {
  if (_db || _fbTried) return _db;
  _fbTried = true;
  try {
    const sa = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
    if (!sa) return null;
    const admin = require('firebase-admin');
    if (!admin.apps.length) {
      admin.initializeApp({ credential: admin.credential.cert(JSON.parse(sa)) });
    }
    _db = admin.firestore();
    return _db;
  } catch (e) {
    console.error('[firebase] init failed:', e.message);
    return null;
  }
}

function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function normGmail(g) {
  return (g || '').trim().toLowerCase();
}

function envKey(name) {
  const v = (process.env[name] || '').trim();
  return v.startsWith('your_') ? '' : v;
}

// ── Identity: deterministic Gmail → UID (FG-XXXX-XXXX) ──
function genUid() {
  return `FG-${crypto.randomInt(1000, 9999)}-${crypto.randomInt(1000, 9999)}`;
}

// Transaction masked id: globally unique AND derived from the account UID
// (longer than the UID, embeds its numeric tail for traceability).
function genMaskedId(uid) {
  const tail = uid.replace(/\D/g, '').slice(-4) || '0000';
  return `TX-${tail}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
}

// ── Account store ──
async function getOrCreateAccount(gmail) {
  const norm = normGmail(gmail);
  if (!norm || !norm.includes('@')) throw new Error('A valid Gmail address is required.');
  const hash = sha256(norm);
  const db = getDb();

  if (!db) {
    let acc = _mem.accounts.get(hash);
    if (!acc) {
      acc = {
        gmail_hash: hash, gmail: norm, uid: genUid(),
        balance: 100000, avg_spend: 1200, downstream_hops: 1,
        account_age_days: 180, past_flags: 0, tx_count: 0,
        created_at: Date.now(),
      };
      _mem.accounts.set(hash, acc);
    }
    return acc;
  }

  const ref = db.collection('accounts').doc(hash);
  const snap = await ref.get();
  if (snap.exists) return { id: snap.id, ...snap.data() };

  const acc = {
    gmail_hash: hash, gmail: norm, uid: genUid(),
    balance: 100000, avg_spend: 1200, downstream_hops: 1,
    account_age_days: 180, past_flags: 0, tx_count: 0,
    created_at: Date.now(),
  };
  await ref.set(acc);
  return { id: hash, ...acc };
}

async function findAccount(identifier) {
  const ident = (identifier || '').trim();
  const norm = normGmail(ident);
  const db = getDb();
  if (!db) {
    for (const acc of _mem.accounts.values()) {
      if (acc.gmail === norm || acc.uid === ident.toUpperCase()) return acc;
    }
    return null;
  }
  // try gmail hash first, then uid lookup
  let snap = await db.collection('accounts').doc(sha256(norm)).get();
  if (snap.exists) return { id: snap.id, ...snap.data() };
  const q = await db.collection('accounts').where('uid', '==', ident.toUpperCase()).limit(1).get();
  if (!q.empty) { const d = q.docs[0]; return { id: d.id, ...d.data() }; }
  return null;
}

async function getAccountById(id) {
  const db = getDb();
  if (!db) return [..._mem.accounts.values()].find(a => a.gmail_hash === id) || null;
  const snap = await db.collection('accounts').doc(id).get();
  return snap.exists ? { id: snap.id, ...snap.data() } : null;
}

// ── Transaction store ──
async function addTransaction(txn) {
  const db = getDb();
  if (!db) { _mem.txns.set(txn.masked_id, txn); return txn.masked_id; }
  const ref = db.collection('transactions').doc();
  await ref.set({ ...txn, created_at: Date.now() });
  return ref.id;
}

// Atomic-ish balance update + txn insert for APPROVED payments.
async function recordApproved(accountId, txn, amount) {
  const db = getDb();
  if (!db) {
    const acc = await getAccountById(accountId);
    const n = acc.tx_count || 0;
    acc.balance = +(acc.balance - amount).toFixed(2);
    acc.avg_spend = +(((acc.avg_spend * n) + amount) / (n + 1)).toFixed(2);
    acc.tx_count = n + 1;
    _mem.txns.set(txn.masked_id, { ...txn, created_at: Date.now() });
    return;
  }
  const acctRef = db.collection('accounts').doc(accountId);
  const txnRef = db.collection('transactions').doc();
  await db.runTransaction(async (t) => {
    const snap = await t.get(acctRef);
    const acc = snap.data();
    const n = acc.tx_count || 0;
    t.update(acctRef, {
      balance: +(acc.balance - amount).toFixed(2),
      avg_spend: +(((acc.avg_spend * n) + amount) / (n + 1)).toFixed(2),
      tx_count: n + 1,
      updated_at: Date.now(),
    });
    t.set(txnRef, { ...txn, created_at: Date.now() });
  });
}

async function recordBlocked(accountId, txn) {
  const db = getDb();
  if (!db) { _mem.txns.set(txn.masked_id, { ...txn, created_at: Date.now() }); return; }
  await db.collection('transactions').add({ ...txn, account_id: accountId, created_at: Date.now() });
}

async function recentTransactions(accountId, uid, limit = 15) {
  const db = getDb();
  const shape = (d) => ({
    masked_id: d.masked_id, receiver_identifier: d.receiver_upi || d.receiver_identifier,
    amount: d.amount, risk_score: d.risk_score, status: d.status,
    triggered_rules: d.flags || d.triggered_rules || [], created_at: d.created_at,
  });
  if (!db) {
    return [..._mem.txns.values()]
      .filter(t => t.account_id === accountId || t.uid === uid)
      .sort((a, b) => b.created_at - a.created_at).slice(0, limit).map(shape);
  }
  const q = await db.collection('transactions')
    .where('uid', '==', uid).orderBy('created_at', 'desc').limit(limit).get();
  return q.docs.map(d => shape(d.data()));
}

async function getTxnByMasked(maskedId) {
  const db = getDb();
  if (!db) return _mem.txns.get(maskedId) || null;
  const q = await db.collection('transactions').where('masked_id', '==', maskedId).limit(1).get();
  return q.empty ? null : q.docs[0].data();
}

async function overrideTxn(maskedId) {
  const db = getDb();
  const txn = await getTxnByMasked(maskedId);
  if (!txn) return { ok: false, error: 'transaction_not_found' };
  if (txn.status !== 'BLOCKED') return { ok: false, error: `cannot_override_${String(txn.status).toLowerCase()}` };

  if (!db) {
    txn.status = 'OVERRIDDEN';
    const acc = await getAccountById(txn.account_id);
    const n = acc.tx_count || 0;
    acc.balance = +(acc.balance - txn.amount).toFixed(2);
    acc.avg_spend = +(((acc.avg_spend * n) + txn.amount) / (n + 1)).toFixed(2);
    acc.tx_count = n + 1;
    return { ok: true, masked_id: maskedId, status: 'OVERRIDDEN' };
  }
  const acctRef = db.collection('accounts').doc(txn.account_id);
  const q = await db.collection('transactions').where('masked_id', '==', maskedId).limit(1).get();
  const txnRef = q.docs[0].ref;
  await db.runTransaction(async (t) => {
    const snap = await t.get(acctRef);
    const acc = snap.data();
    const n = acc.tx_count || 0;
    t.update(acctRef, {
      balance: +(acc.balance - txn.amount).toFixed(2),
      avg_spend: +(((acc.avg_spend * n) + txn.amount) / (n + 1)).toFixed(2),
      tx_count: n + 1, updated_at: Date.now(),
    });
    t.update(txnRef, { status: 'OVERRIDDEN' });
  });
  return { ok: true, masked_id: maskedId, status: 'OVERRIDDEN' };
}

// ── Deterministic rule engine (mirrors app.py) ──
const RULES = [
  ['VALUE_SPIKE', '+35: amount >= 10x avg_spend', 35],
  ['NETWORK_LAYERING', '+35: downstream_hops >= 4', 35],
  ['RECEIVER_REPUTATION', '+30: receiver_age_days < 7 OR past_flags > 0', 30],
];
const THRESHOLD = 40;

function evaluate(amount, avgSpend, hops, receiverAge, pastFlags) {
  let score = 0; const flags = [];
  if (amount >= 10 * avgSpend) { score += 35; flags.push('VALUE_SPIKE'); }
  if (hops >= 4) { score += 35; flags.push('NETWORK_LAYERING'); }
  if (receiverAge < 7 || pastFlags > 0) { score += 30; flags.push('RECEIVER_REPUTATION'); }
  return { score: Math.min(score, 100), flags, rules: RULES };
}

// ── AI provider cascade: NVIDIA → Groq → Gemini → offline ──
const NVIDIA_URL = 'https://integrate.api.nvidia.com/v1/chat/completions';
const NVIDIA_MODELS = ['meta/llama-3.3-70b-instruct', 'meta/llama-3.1-405b-instruct', 'deepseek-ai/deepseek-r1'];
const GROQ_URL = 'https://api.groq.com/openai/v1/chat/completions';
const GROQ_MODELS = ['llama-3.3-70b-versatile', 'openai/gpt-oss-120b', 'llama-3.1-8b-instant'];
const GEMINI_MODELS = ['gemini-2.5-flash', 'gemini-2.0-flash'];

function buildPrompt(maskedId, score, flags) {
  return `You are an autonomous bank cyber-analyst for FraudGuard AI middleware.\n` +
    `A transaction ${maskedId} scored ${score}/100 risk and triggered rules: ${flags.length ? flags.join(', ') : 'none'}.\n` +
    `Write a concise forensic report with EXACTLY two sections:\n` +
    `FORENSIC DEDUCTION: one sharp sentence connecting the triggered flags.\n` +
    `RECOMMENDED ACTION: two concise sentences recommending account freeze and compliance escalation.\n` +
    `Do not include any personal data — you only know the masked ID and score.`;
}

function fallbackReport(maskedId, score, flags, reason = '') {
  return `FORENSIC DEDUCTION: Transaction ${maskedId} scored ${score}/100 with flags ` +
    `${flags.length ? flags.join(', ') : 'none'}${reason ? ' — ' + reason : ''} indicating coordinated mule-account behavior.\n\n` +
    `RECOMMENDED ACTION: Freeze the sender account immediately and preserve transaction logs. ` +
    `Escalate to the financial crime compliance team for SAR filing within 24 hours.`;
}

async function tryOpenAICompat(url, models, apiKey, provider, prompt) {
  for (const model of models) {
    try {
      const r = await fetch(url, {
        method: 'POST',
        headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model, temperature: 0.2, stream: false,
          messages: [{ role: 'user', content: prompt }],
        }),
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      const text = j.choices?.[0]?.message?.content || '';
      if (text.trim()) return { provider, model, report: text };
    } catch (e) {
      console.warn(`[${provider}] ${model} failed:`, e.message);
    }
  }
  return null;
}

async function tryGemini(models, apiKey, prompt) {
  for (const model of models) {
    try {
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${apiKey}`;
      const r = await fetch(url, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { temperature: 0.2 },
        }),
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      const text = (j.candidates?.[0]?.content?.parts || []).map(p => p.text || '').join('');
      if (text.trim()) return { provider: 'gemini', model, report: text };
    } catch (e) {
      console.warn(`[gemini] ${model} failed:`, e.message);
    }
  }
  return null;
}

async function generateReport(maskedId, score, flags) {
  const prompt = buildPrompt(maskedId, score, flags);
  const chain = [
    ['nvidia', () => envKey('NVIDIA_API_KEY') && tryOpenAICompat(NVIDIA_URL, NVIDIA_MODELS, envKey('NVIDIA_API_KEY'), 'nvidia', prompt)],
    ['groq', () => envKey('GROQ_API_KEY') && tryOpenAICompat(GROQ_URL, GROQ_MODELS, envKey('GROQ_API_KEY'), 'groq', prompt)],
    ['gemini', () => envKey('GEMINI_API_KEY') && tryGemini(GEMINI_MODELS, envKey('GEMINI_API_KEY'), prompt)],
  ];
  for (const [name, fn] of chain) {
    if (!envKey({ nvidia: 'NVIDIA_API_KEY', groq: 'GROQ_API_KEY', gemini: 'GEMINI_API_KEY' }[name])) continue;
    const res = await fn();
    if (res) return res;
    console.warn(`[cascade] ${name} exhausted — failing over`);
  }
  return { provider: 'offline', model: null, report: fallbackReport(maskedId, score, flags, 'all AI providers unreachable') };
}

// ── HTTP helpers ──
function json(statusCode, body) {
  return { statusCode, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }, body: JSON.stringify(body) };
}

function accountPayload(a, backend) {
  return {
    gmail: a.gmail, uid: a.uid, fake_account_no: a.uid, // uid aliases fake_account_no for UI compat
    sim_upi: `acc${(a.uid.match(/\d/g) || []).join('').slice(-8)}@simupi`,
    balance: +(a.balance || 0).toFixed ? +(+a.balance).toFixed(2) : a.balance,
    avg_spend: +(+a.avg_spend).toFixed(2),
    downstream_hops: a.downstream_hops, account_age_days: a.account_age_days,
    past_flags: a.past_flags, sync_backend: backend,
  };
}

function accountIdOf(a) { return a.id || a.gmail_hash; }

module.exports = {
  getDb, sha256, normGmail, envKey, genUid, genMaskedId,
  getOrCreateAccount, findAccount, getAccountById, accountIdOf,
  addTransaction, recordApproved, recordBlocked, recentTransactions,
  getTxnByMasked, overrideTxn, evaluate, RULES, THRESHOLD,
  generateReport, json, accountPayload,
};
