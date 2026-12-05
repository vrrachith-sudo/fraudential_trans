// FraudGuard AI — shared backend library for Netlify Functions.
// Firestore is the system of record in production (SQLite is local-dev only).
// AI provider cascade: NVIDIA → Groq → Gemini → deterministic offline fallback.
// All AI calls happen server-side; keys live in Netlify env vars, never in the browser.
//
// Firestore access modes (auto-detected):
//   1. FIREBASE_SERVICE_ACCOUNT_JSON set → firebase-admin (preferred, server-side)
//   2. FIREBASE_API_KEY + FIREBASE_PROJECT_ID + FIREBASE_APP_ID set →
//      Firebase Web SDK (client SDK works fine in Node; protected by Security Rules)
//   3. neither → in-memory fallback (data resets on cold start)

const crypto = require('crypto');

// ── Store abstraction ──
let _store = null;
let _storeTried = false;
const _mem = { accounts: new Map(), txns: new Map() }; // gmailHash -> account, maskedId -> txn

function envKey(name) {
  const v = (process.env[name] || '').trim();
  return v.startsWith('your_') ? '' : v;
}

// Minimal unified Firestore interface over admin SDK / web SDK.
async function getStore() {
  if (_store || _storeTried) return _store;
  _storeTried = true;

  const saJson = envKey('FIREBASE_SERVICE_ACCOUNT_JSON');
  const apiKey = envKey('FIREBASE_API_KEY');
  const projectId = envKey('FIREBASE_PROJECT_ID');
  const appId = envKey('FIREBASE_APP_ID');

  try {
    if (saJson) {
      const admin = require('firebase-admin');
      if (!admin.apps.length) {
        admin.initializeApp({ credential: admin.credential.cert(JSON.parse(saJson)) });
      }
      const adb = admin.firestore();
      _store = {
        mode: 'admin',
        async getDoc(path) {
          const s = await adb.doc(path).get();
          return { exists: s.exists, id: s.id, data: () => s.data() };
        },
        async setDoc(path, data) { await adb.doc(path).set(data); },
        async addDoc(col, data) { return (await adb.collection(col).add(data)).id; },
        async queryDocs(col, wheres = [], order = null, lim = 50) {
          let q = adb.collection(col);
          for (const [f, op, v] of wheres) q = q.where(f, op, v);
          if (order) q = q.orderBy(order.field, order.dir || 'desc');
          q = q.limit(lim);
          const snap = await q.get();
          return snap.docs.map(d => ({ id: d.id, ...d.data() }));
        },
        async runTx(fn) {
          await adb.runTransaction(async (t) => {
            await fn({
              get: (p) => t.get(adb.doc(p)).then(s => ({ exists: s.exists, data: () => s.data() })),
              set: (p, d) => t.set(adb.doc(p), d),
              update: (p, d) => t.update(adb.doc(p), d),
            });
          });
        },
      };
      return _store;
    }

    if (apiKey && projectId && appId) {
      const { initializeApp, getApps, getApp } = await import('firebase/app');
      const fs = await import('firebase/firestore');
      const app = getApps().length ? getApp() : initializeApp({
        apiKey, projectId, appId,
        authDomain: envKey('FIREBASE_AUTH_DOMAIN') || `${projectId}.firebaseapp.com`,
      });
      const fdb = fs.getFirestore(app);
      const norm = (s) => ({ exists: s.exists(), id: s.id, data: () => s.data() });
      _store = {
        mode: 'client',
        async getDoc(path) {
          const seg = path.split('/');
          const ref = seg.length === 1 ? fs.doc(fdb, seg[0]) : fs.doc(fdb, ...seg);
          return norm(await fs.getDoc(ref));
        },
        async setDoc(path, data) {
          const seg = path.split('/');
          await fs.setDoc(fs.doc(fdb, ...seg), data);
        },
        async addDoc(col, data) {
          const ref = await fs.addDoc(fs.collection(fdb, col), data);
          return ref.id;
        },
        async queryDocs(col, wheres = [], order = null, lim = 50) {
          const cons = [fs.collection(fdb, col)];
          for (const [f, op, v] of wheres) cons.push(fs.where(f, op, v));
          if (order) cons.push(fs.orderBy(order.field, order.dir || 'desc'));
          cons.push(fs.limit(lim));
          const snap = await fs.getDocs(fs.query(...cons));
          return snap.docs.map(d => ({ id: d.id, ...d.data() }));
        },
        async runTx(fn) {
          await fs.runTransaction(fdb, async (t) => {
            await fn({
              get: async (p) => norm(await t.get(fs.doc(fdb, ...p.split('/')))),
              set: (p, d) => t.set(fs.doc(fdb, ...p.split('/')), d),
              update: (p, d) => t.update(fs.doc(fdb, ...p.split('/')), d),
            });
          });
        },
      };
      return _store;
    }
  } catch (e) {
    console.error('[firebase] init failed:', e.message);
    _store = null;
  }
  return null;
}

function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function normGmail(g) {
  return (g || '').trim().toLowerCase();
}

// ── Identity: deterministic Gmail → UID (FG-XXXX-XXXX) ──
function genUid() {
  return `FG-${crypto.randomInt(1000, 9999)}-${crypto.randomInt(1000, 9999)}`;
}

// Transaction masked id: globally unique AND derived from the account UID
// (longer than the UID, embeds its numeric tail for traceability).
function genMaskedId(uid) {
  const tail = (uid.match(/\d/g) || []).join('').slice(-4) || '0000';
  return `TX-${tail}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
}

function newAccount(norm, hash) {
  // deterministic age 90-360d so created_at matches the seeded history span
  const h = parseInt(hash.slice(0, 8), 16);
  const ageDays = 90 + (h % 271);
  return {
    gmail_hash: hash, gmail: norm, uid: genUid(),
    balance: 100000, avg_spend: 1200, downstream_hops: 1,
    account_age_days: ageDays, past_flags: 0, tx_count: 0,
    created_at: Date.now() - ageDays * 86400 * 1000,
  };
}

// ── Account store ──
async function getOrCreateAccount(gmail) {
  const norm = normGmail(gmail);
  if (!norm || !norm.includes('@')) throw new Error('A valid Gmail address is required.');
  const hash = sha256(norm);
  const store = await getStore();

  if (!store) {
    let acc = _mem.accounts.get(hash);
    if (!acc) {
      acc = { id: hash, ...newAccount(norm, hash) };
      _mem.accounts.set(hash, acc);
    }
    return acc;
  }

  const path = `accounts/${hash}`;
  const snap = await store.getDoc(path);
  if (snap.exists) return { id: snap.id, ...snap.data() };

  const acc = newAccount(norm, hash);
  await store.setDoc(path, acc);
  return { id: hash, ...acc };
}

async function findAccount(identifier) {
  const ident = (identifier || '').trim();
  const norm = normGmail(ident);
  const store = await getStore();
  if (!store) {
    for (const acc of _mem.accounts.values()) {
      if (acc.gmail === norm || acc.uid === ident.toUpperCase()) return acc;
    }
    return null;
  }
  const snap = await store.getDoc(`accounts/${sha256(norm)}`);
  if (snap.exists) return { id: snap.id, ...snap.data() };
  const q = await store.queryDocs('accounts', [['uid', '==', ident.toUpperCase()]], null, 1);
  return q.length ? { id: q[0].id ?? q[0].gmail_hash, ...q[0] } : null;
}

async function getAccountById(id) {
  const store = await getStore();
  if (!store) return [..._mem.accounts.values()].find(a => (a.id || a.gmail_hash) === id) || null;
  const snap = await store.getDoc(`accounts/${id}`);
  return snap.exists ? { id: snap.id, ...snap.data() } : null;
}

// ── Transaction store ──
function txnDocId() {
  // client SDK: doc(collection) auto-id isn't exposed via our wrapper, so use random id
  return crypto.randomUUID();
}

async function recordApproved(accountId, txn, amount) {
  const store = await getStore();
  const apply = (acc) => {
    const n = acc.tx_count || 0;
    return {
      balance: +(acc.balance - amount).toFixed(2),
      avg_spend: +(((acc.avg_spend * n) + amount) / (n + 1)).toFixed(2),
      tx_count: n + 1, updated_at: Date.now(),
    };
  };
  if (!store) {
    const acc = await getAccountById(accountId);
    Object.assign(acc, apply(acc));
    _mem.txns.set(txn.masked_id, { ...txn, account_id: accountId, created_at: txn.created_at || Date.now() });
    return;
  }
  const docId = txnDocId();
  await store.runTx(async (t) => {
    const snap = await t.get(`accounts/${accountId}`);
    if (!snap.exists) throw new Error('account_not_found');
    t.update(`accounts/${accountId}`, apply(snap.data()));
    t.set(`transactions/${docId}`, { ...txn, account_id: accountId, created_at: txn.created_at || Date.now() });
  });
}

async function recordBlocked(accountId, txn) {
  const store = await getStore();
  const doc = { ...txn, account_id: accountId, created_at: txn.created_at || Date.now() };
  if (!store) { _mem.txns.set(txn.masked_id, doc); return; }
  // increment live past_flags + insert txn atomically
  await store.runTx(async (t) => {
    const snap = await t.get(`accounts/${accountId}`);
    if (snap.exists) t.update(`accounts/${accountId}`, { past_flags: (snap.data().past_flags || 0) + 1, updated_at: Date.now() });
    const id = txnDocId();
    t.set(`transactions/${id}`, doc);
  });
}

async function recentTransactions(accountId, uid, limit = 15) {
  const shape = (d) => ({
    masked_id: d.masked_id, receiver_identifier: d.receiver_upi || d.receiver_identifier,
    amount: d.amount, risk_score: d.risk_score, status: d.status,
    triggered_rules: d.flags || d.triggered_rules || [], created_at: d.created_at,
  });
  const store = await getStore();
  if (!store) {
    return [..._mem.txns.values()]
      .filter(t => t.account_id === accountId || t.uid === uid)
      .sort((a, b) => b.created_at - a.created_at).slice(0, limit).map(shape);
  }
  // no orderBy → avoids needing a composite index; sort in memory (per-account sets are small)
  const docs = await store.queryDocs('transactions', [['uid', '==', uid]], null, 200);
  return docs
    .sort((a, b) => (b.created_at || 0) - (a.created_at || 0))
    .slice(0, limit)
    .map(shape);
}

async function getTxnByMasked(maskedId) {
  const store = await getStore();
  if (!store) return _mem.txns.get(maskedId) || null;
  const docs = await store.queryDocs('transactions', [['masked_id', '==', maskedId]], null, 1);
  return docs.length ? docs[0] : null;
}

async function overrideTxn(maskedId) {
  const store = await getStore();
  const txn = await getTxnByMasked(maskedId);
  if (!txn) return { ok: false, error: 'transaction_not_found' };
  if (txn.status !== 'BLOCKED') return { ok: false, error: `cannot_override_${String(txn.status).toLowerCase()}` };

  // locate the txn doc id for update
  let txnDocPath = null;
  if (store) {
    const docs = await store.queryDocs('transactions', [['masked_id', '==', maskedId]], null, 1);
    txnDocPath = docs.length ? `transactions/${docs[0].id}` : null;
  }

  const applyDebit = (acc) => {
    const n = acc.tx_count || 0;
    return {
      balance: +(acc.balance - txn.amount).toFixed(2),
      avg_spend: +(((acc.avg_spend * n) + txn.amount) / (n + 1)).toFixed(2),
      tx_count: n + 1, updated_at: Date.now(),
    };
  };

  if (!store) {
    txn.status = 'OVERRIDDEN';
    const acc = await getAccountById(txn.account_id);
    if (acc) Object.assign(acc, applyDebit(acc));
    return { ok: true, masked_id: maskedId, status: 'OVERRIDDEN' };
  }
  await store.runTx(async (t) => {
    const snap = await t.get(`accounts/${txn.account_id}`);
    if (snap.exists) t.update(`accounts/${txn.account_id}`, applyDebit(snap.data()));
    if (txnDocPath) t.update(txnDocPath, { status: 'OVERRIDDEN' });
  });
  return { ok: true, masked_id: maskedId, status: 'OVERRIDDEN' };
}

// ── Live feature queries (computed from stored transactions) ──
async function accountTxns(uid, limit = 500) {
  const store = await getStore();
  if (!store) return [..._mem.txns.values()].filter(t => t.uid === uid).slice(0, limit);
  return store.queryDocs('transactions', [['uid', '==', uid]], null, limit);
}

async function blockedCount(accountId, uid) {
  const txns = await accountTxns(uid);
  return txns.filter(t => t.status === 'BLOCKED').length;
}

async function txnsSince(accountId, uid, sinceTs) {
  const txns = await accountTxns(uid);
  return txns.filter(t => (t.created_at || 0) >= sinceTs).length;
}

async function receiverStats(receiverUpi) {
  if (!receiverUpi) return null;
  const store = await getStore();
  let docs;
  if (!store) {
    docs = [..._mem.txns.values()].filter(t => t.receiver_upi === receiverUpi || t.receiver_identifier === receiverUpi);
  } else {
    docs = await store.queryDocs('transactions', [['receiver_upi', '==', receiverUpi]], null, 200);
  }
  if (!docs.length) return null;
  const times = docs.map(d => d.created_at || 0);
  return {
    first_seen: Math.min(...times),
    txn_count: docs.length,
    blocked: docs.filter(d => d.status === 'BLOCKED').length,
  };
}

function pseudoReceiverAgeDays(receiverUpi) {
  // deterministic stand-in age for unseen receivers — stable per receiver
  const h = parseInt(sha256(receiverUpi || '').slice(0, 8), 16);
  return 30 + (h % 330);
}

// ── UPI history simulation ──
// Seeds a deterministic synthetic transaction history for a brand-new account so
// every live feature is computed from real stored rows. Same gmail → same
// history shape (seeded PRNG).
const SEED_RECEIVERS = [
  "udupi.store@okaxis", "croma.retail@okicici", "swiggy.instamart@ybl",
  "amazon.in@oksbi", "irctc.trains@okhdfcbank", "phonepe.merchant@pty",
  "netflix@pyms", "spotify@pyms", "uber.rides@okaxis", "zomato.food@ybl",
];
const SEED_RISKY_RECEIVERS = [
  "prize.claim99@ybl", "crypto.doubler@wzrd", "kyc.update@micros",
  "lottery.win@paytm", "refund.agent@oksbi",
];

function mulberry32(seed) {
  return function () {
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

async function txnCount(accountId, uid) {
  return (await accountTxns(uid, 500)).length;
}

async function seedHistory(account, accountId) {
  // Generate & persist ~20-28 backdated transactions (>1h old). Returns count.
  const rng = mulberry32(parseInt(sha256(account.gmail).slice(0, 8), 16));
  const rand = (a, b) => a + (b - a) * rng();
  const randint = (a, b) => Math.floor(rand(a, b + 1));
  const choice = (arr) => arr[Math.floor(rng() * arr.length)];
  const triangular = (a, b, c) => {
    const u = rng();
    const fc = (c - a) / (b - a);
    return u < fc ? a + Math.sqrt(u * (b - a) * (c - a)) : b - Math.sqrt((1 - u) * (b - a) * (b - c));
  };

  const now = Date.now();
  const span = Math.max(30, account.account_age_days || 180) * 86400 * 1000;
  const n = randint(20, 28);
  let written = 0;

  for (let i = 0; i < n; i++) {
    const ts = now - rand(3700000, span);
    const risky = rng() < 0.06;
    let receiver, amount, status, score, flags;
    if (risky) {
      receiver = choice(SEED_RISKY_RECEIVERS);
      amount = +rand(8000, 60000).toFixed(2);
      status = 'BLOCKED';
      score = choice([70, 85, 100]);
      flags = ['VALUE_SPIKE', 'NETWORK_LAYERING', 'RECEIVER_REPUTATION'].slice(0, randint(1, 3));
    } else {
      receiver = choice(SEED_RECEIVERS);
      amount = +triangular(100, 3200, 700).toFixed(2);
      if (rng() < 0.04) amount = +rand(8000, 12000).toFixed(2);
      status = 'APPROVED';
      score = randint(0, 38);
      flags = [];
    }
    const txn = {
      masked_id: 'TX_' + crypto.randomBytes(2).toString('hex').toUpperCase(),
      uid: account.uid, account_id: accountId, sender_account_no: account.uid,
      receiver_upi: receiver, amount, risk_score: score, status, flags,
      created_at: ts,
    };
    if (status === 'APPROVED') await recordApproved(accountId, txn, amount);
    else await recordBlocked(accountId, txn);
    written++;
  }
  return written;
}

// ── Deterministic rule-based scorer — live features only ──
const RULE_DEFS = [
  ['VALUE_SPIKE', 'amount >= 10x live avg_spend', 35, (f) => f.amount >= 10 * f.avg_spend],
  ['NETWORK_LAYERING', 'downstream_hops >= 4', 35, (f) => f.downstream_hops >= 4],
  ['RECEIVER_REPUTATION', 'receiver age < 7d OR receiver flags OR repeat-offender account (>=8 blocks)', 30,
    (f) => f.receiver_age_days < 7 || f.receiver_flags > 0 || f.account_flags >= 8],
  ['BALANCE_EXPOSURE', 'amount > 50% of live balance', 15, (f) => f.balance > 0 && f.amount > 0.5 * f.balance],
  ['VELOCITY_ANOMALY', '>=3 transactions in the last hour', 10, (f) => f.txns_last_hour >= 3],
];
const THRESHOLD = 40;

function evaluate(f) {
  let score = 0; const flags = []; const rules = [];
  for (const [code, desc, points, test] of RULE_DEFS) {
    const hit = !!test(f);
    if (hit) { score += points; flags.push(code); }
    rules.push({ code, desc, points, triggered: hit });
  }
  return { score: Math.min(score, 100), flags, rules };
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
    ['nvidia', 'NVIDIA_API_KEY', () => tryOpenAICompat(NVIDIA_URL, NVIDIA_MODELS, envKey('NVIDIA_API_KEY'), 'nvidia', prompt)],
    ['groq', 'GROQ_API_KEY', () => tryOpenAICompat(GROQ_URL, GROQ_MODELS, envKey('GROQ_API_KEY'), 'groq', prompt)],
    ['gemini', 'GEMINI_API_KEY', () => tryGemini(GEMINI_MODELS, envKey('GEMINI_API_KEY'), prompt)],
  ];
  for (const [name, keyVar, fn] of chain) {
    if (!envKey(keyVar)) continue;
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
  const digits = (a.uid.match(/\d/g) || []).join('').slice(-8);
  return {
    gmail: a.gmail, uid: a.uid, fake_account_no: a.uid, // uid aliases fake_account_no for UI compat
    sim_upi: `acc${digits}@simupi`,
    balance: +(+a.balance).toFixed(2),
    avg_spend: +(+a.avg_spend).toFixed(2),
    downstream_hops: a.downstream_hops, account_age_days: a.account_age_days,
    past_flags: a.past_flags,
    risk_status: (a.past_flags || 0) >= 5 ? 'FLAGGED' : 'ACTIVE',
    sync_backend: backend,
  };
}

function accountIdOf(a) { return a.id || a.gmail_hash; }

function storeMode() {
  // cheap sync hint for status text; actual store resolves lazily
  if (envKey('FIREBASE_SERVICE_ACCOUNT_JSON')) return 'firestore-admin';
  if (envKey('FIREBASE_API_KEY') && envKey('FIREBASE_PROJECT_ID') && envKey('FIREBASE_APP_ID')) return 'firestore';
  return 'memory-fallback';
}

module.exports = {
  getStore, storeMode, sha256, normGmail, envKey, genUid, genMaskedId,
  getOrCreateAccount, findAccount, getAccountById, accountIdOf,
  recordApproved, recordBlocked, recentTransactions,
  getTxnByMasked, overrideTxn, evaluate, RULES: RULE_DEFS, THRESHOLD,
  blockedCount, txnsSince, receiverStats, pseudoReceiverAgeDays,
  txnCount, seedHistory, accountTxns,
  generateReport, json, accountPayload,
};
