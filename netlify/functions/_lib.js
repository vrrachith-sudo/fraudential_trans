// FraudGuard AI — shared backend library for Netlify Functions.
// Firestore is the system of record in production (SQLite is local-dev only).
// AI provider cascade: Groq → Gemini → NVIDIA → deterministic offline fallback.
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
let _storeError = null;
const _mem = { accounts: new Map(), txns: new Map(), pool: new Map() }; // gmailHash -> account, maskedId -> txn, uid -> {gmail,claimed_at}
const POOL_SIZE = 50;
const INITIAL_BALANCE = 10000;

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
      // Firestore REST API — zero npm deps, immune to Netlify bundling issues.
      // Auth via ?key=API_KEY; access governed by Firestore Security Rules.
      const KEY = apiKey;
      const BASE = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents`;

      const enc = (v) => {
        if (v === null || v === undefined) return { nullValue: null };
        if (typeof v === 'boolean') return { booleanValue: v };
        if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
        return { stringValue: String(v) };
      };
      const fieldsOf = (data) => {
        const f = {};
        for (const [k, v] of Object.entries(data || {})) f[k] = enc(v);
        return f;
      };
      const decVal = (t) => {
        if (!t || typeof t !== 'object') return t;
        if ('stringValue' in t) return t.stringValue;
        if ('integerValue' in t) return parseInt(t.integerValue, 10);
        if ('doubleValue' in t) return t.doubleValue;
        if ('booleanValue' in t) return t.booleanValue;
        if ('nullValue' in t) return null;
        if ('timestampValue' in t) return Date.parse(t.timestampValue);
        return t;
      };
      const decodeDoc = (d) => {
        const out = {};
        for (const [k, v] of Object.entries(d.fields || {})) out[k] = decVal(v);
        return out;
      };
      const docUrl = (path) => `${BASE}/${path.split('/').map(encodeURIComponent).join('/')}?key=${KEY}`;
      const colUrl = (col) => `${BASE}/${encodeURIComponent(col)}?key=${KEY}`;
      const req = async (url, opts = {}) => {
        const r = await fetch(url, {
          method: opts.method || 'GET',
          headers: { 'Content-Type': 'application/json' },
          body: opts.body ? JSON.stringify(opts.body) : undefined,
        });
        if (r.status === 404) return null;
        if (!r.ok) throw new Error(`firestore ${r.status}: ${(await r.text()).slice(0, 200)}`);
        return r.json();
      };
      const norm = (d) => d ? { exists: true, id: d.name.split('/').pop(), data: () => decodeDoc(d) } : { exists: false, id: null, data: () => null };

      _store = {
        mode: 'client-rest',
        async getDoc(path) { return norm(await req(docUrl(path))); },
        async setDoc(path, data) {
          // PATCH merges top-level fields; our docs are flat so this == replace
          await req(docUrl(path), { method: 'PATCH', body: { fields: fieldsOf(data) } });
        },
        async addDoc(col, data) {
          const d = await req(colUrl(col), { method: 'POST', body: { fields: fieldsOf(data) } });
          return d.name.split('/').pop();
        },
        async queryDocs(col, wheres = [], order = null, lim = 50) {
          // list collection (single page up to 1000), filter/sort in memory —
          // per-collection sizes are small for this app's scale
          const d = await req(`${colUrl(col)}&pageSize=1000`);
          const docs = (d && d.documents) || [];
          let dec = docs.map(dd => ({ id: dd.name.split('/').pop(), ...decodeDoc(dd) }));
          for (const [f, op, v] of wheres) {
            dec = dec.filter(x => op === '==' ? x[f] === v : true);
          }
          if (order) {
            const dir = order.dir === 'asc' ? 1 : -1;
            dec.sort((a, b) => ((a[order.field] || 0) - (b[order.field] || 0)) * dir);
          }
          return dec.slice(0, lim);
        },
        async runTx(fn) {
          // REST has no multi-doc transactions — emulate: read all paths first,
          // apply writes after. Adequate at this app's scale.
          const ops = [];
          const t = {
            get: async (p) => norm(await req(docUrl(p))),
            set: (p, d) => ops.push({ p, d, full: true }),
            update: (p, d) => ops.push({ p, d, full: false }),
          };
          await fn(t);
          for (const op of ops) {
            // Firestore PATCH without updateMask REPLACES the whole document.
            // For partial updates we must pass updateMask.fieldPaths explicitly.
            let url = docUrl(op.p);
            if (!op.full) {
              for (const k of Object.keys(op.d)) url += `&updateMask.fieldPaths=${encodeURIComponent(k)}`;
            }
            await req(url, { method: 'PATCH', body: { fields: fieldsOf(op.d) } });
          }
        },
      };
      return _store;
    }
  } catch (e) {
    _storeError = `${e.name}: ${e.message}`;
    console.error('[firebase] init failed:', e.message);
    _store = null;
  }
  return null;
}

function storeDebug() {
  return {
    hasStore: !!_store, tried: _storeTried, error: _storeError,
    saJson: !!envKey('FIREBASE_SERVICE_ACCOUNT_JSON'),
    webConfig: !!(envKey('FIREBASE_API_KEY') && envKey('FIREBASE_PROJECT_ID') && envKey('FIREBASE_APP_ID')),
  };
}

function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function normGmail(g) {
  return (g || '').trim().toLowerCase();
}

// ── Identity: deterministic Gmail → UID claimed from a 50-UID pool ──
function genUid() {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const seg = () => Array.from({ length: 4 }, () => alpha[crypto.randomInt(alpha.length)]).join('');
  return `FG-${seg()}-${seg()}`;
}

async function ensurePool(store) {
  if (!store) {
    while (_mem.pool.size < POOL_SIZE) _mem.pool.set(genUid(), { gmail: null, claimed_at: null });
    return;
  }
  const docs = await store.queryDocs('uid_pool', [], null, POOL_SIZE + 10);
  if (docs.length >= POOL_SIZE) return;
  for (let i = docs.length; i < POOL_SIZE; i++) {
    const uid = genUid();
    await store.setDoc(`uid_pool/${uid}`, { uid, gmail: null, claimed_at: null });
  }
}

async function claimUid(store, norm, preferred = null) {
  await ensurePool(store);
  const want = preferred ? String(preferred).trim().toUpperCase() : null;
  if (!store) {
    const entries = [..._mem.pool.entries()].sort((a, b) => a[0].localeCompare(b[0]));
    let pick = want ? entries.find(([k, v]) => k === want && !v.gmail)?.[0] : null;
    if (!pick) pick = entries.find(([, v]) => !v.gmail)?.[0];
    if (!pick) {
      const uid = genUid();
      _mem.pool.set(uid, { gmail: norm, claimed_at: Date.now() });
      return uid;
    }
    _mem.pool.get(pick).gmail = norm;
    _mem.pool.get(pick).claimed_at = Date.now();
    return pick;
  }
  const docs = await store.queryDocs('uid_pool', [], null, POOL_SIZE + 10);
  const sorted = docs.slice().sort((a, b) => String(a.uid || a.id).localeCompare(String(b.uid || b.id)));
  let pick = want
    ? sorted.find(d => (d.uid || d.id) === want && !d.gmail)
    : sorted.find(d => !d.gmail);
  if (!pick) {
    const uid = genUid();
    await store.setDoc(`uid_pool/${uid}`, { uid, gmail: norm, claimed_at: Date.now() });
    return uid;
  }
  const uid = pick.uid || pick.id;
  await store.setDoc(`uid_pool/${uid}`, { uid, gmail: norm, claimed_at: Date.now() });
  return uid;
}

async function listPool(store) {
  await ensurePool(store);
  if (!store) {
    return [..._mem.pool.entries()].map(([uid, v]) => ({
      uid, gmail: v.gmail, claimed: !!v.gmail, claimed_at: v.claimed_at || null,
    })).sort((a, b) => a.uid.localeCompare(b.uid));
  }
  const docs = await store.queryDocs('uid_pool', [], null, POOL_SIZE + 10);
  return docs.map(d => ({
    uid: d.uid || d.id, gmail: d.gmail || null,
    claimed: !!d.gmail, claimed_at: d.claimed_at || null,
  })).sort((a, b) => a.uid.localeCompare(b.uid));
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
    gmail_hash: hash, gmail: norm, uid: null, // uid claimed from pool in getOrCreateAccount
    balance: INITIAL_BALANCE, avg_spend: 1200, downstream_hops: 1,
    account_age_days: ageDays, past_flags: 0, tx_count: 0,
    created_at: Date.now() - ageDays * 86400 * 1000,
  };
}

// ── Account store ──
async function getOrCreateAccount(gmail, preferredUid = null) {
  const norm = normGmail(gmail);
  if (!norm || !norm.includes('@')) throw new Error('A valid Gmail address is required.');
  const hash = sha256(norm);
  const store = await getStore();

  if (!store) {
    let acc = _mem.accounts.get(hash);
    if (!acc) {
      acc = { id: hash, ...newAccount(norm, hash), uid: await claimUid(null, norm, preferredUid) };
      acc.sim_upi = simUpiOf(acc.uid);
      _mem.accounts.set(hash, acc);
    }
    return acc;
  }

  const path = `accounts/${hash}`;
  const snap = await store.getDoc(path);
  if (snap.exists) return { id: snap.id, ...snap.data() };

  const uid = await claimUid(store, norm, preferredUid);
  const acc = { ...newAccount(norm, hash), uid, sim_upi: simUpiOf(uid) };
  await store.setDoc(path, acc);
  return { id: hash, ...acc };
}

function simUpiOf(uid) {
  const digits = [...sha256(uid || '')].map(c => parseInt(c, 16) % 10).join('').slice(0, 10);
  return `fg${digits}@simupi`;
}

async function findAccountByUpi(upi) {
  const want = (upi || '').trim().toLowerCase();
  if (!want) return null;
  const store = await getStore();
  const match = (a) => a && (a.sim_upi === want || simUpiOf(a.uid) === want);
  if (!store) {
    for (const acc of _mem.accounts.values()) if (match(acc)) return acc;
    return null;
  }
  const docs = await store.queryDocs('accounts', [], null, 200);
  for (const d of docs) if (match(d)) return { id: d.id ?? d.gmail_hash, ...d };
  return null;
}

async function findAccount(identifier) {
  const ident = (identifier || '').trim();
  const norm = normGmail(ident);
  const store = await getStore();
  if (!store) {
    for (const acc of _mem.accounts.values()) {
      if (acc.gmail === norm || acc.uid === ident.toUpperCase() || acc.sim_upi === ident.toLowerCase()) return acc;
    }
    return null;
  }
  const snap = await store.getDoc(`accounts/${sha256(norm)}`);
  if (snap.exists) return { id: snap.id, ...snap.data() };
  const byUpi = await findAccountByUpi(ident);
  if (byUpi) return byUpi;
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
  // P2P settlement: resolve receiver account (if it's a registered sim_upi)
  const recvAcc = await findAccountByUpi(txn.receiver_upi || txn.receiver_identifier);
  const recvId = recvAcc && accountIdOf(recvAcc) !== accountId ? accountIdOf(recvAcc) : null;

  if (!store) {
    const acc = await getAccountById(accountId);
    Object.assign(acc, apply(acc));
    if (recvId) { const r = await getAccountById(recvId); r.balance = +(r.balance + amount).toFixed(2); }
    _mem.txns.set(txn.masked_id, { ...txn, account_id: accountId, created_at: txn.created_at || Date.now() });
    return;
  }
  const docId = txnDocId();
  await store.runTx(async (t) => {
    const snap = await t.get(`accounts/${accountId}`);
    if (!snap.exists) throw new Error('account_not_found');
    t.update(`accounts/${accountId}`, apply(snap.data()));
    if (recvId) {
      const rsnap = await t.get(`accounts/${recvId}`);
      if (rsnap.exists) t.update(`accounts/${recvId}`, { balance: +(rsnap.data().balance + amount).toFixed(2), updated_at: Date.now() });
    }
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

async function historyTransactions(uid, limit = 500) {
  const txns = await accountTxns(uid, limit);
  return txns
    .sort((a, b) => (b.created_at || 0) - (a.created_at || 0))
    .map(d => ({
      masked_id: d.masked_id,
      receiver: d.receiver_upi || d.receiver_identifier || '',
      amount: d.amount, risk_score: d.risk_score, status: d.status,
      flags: d.flags || d.triggered_rules || [],
      ai_summary: d.ai_summary || null,
      created_at: d.created_at,
      sender_account_no: d.sender_account_no || d.uid || '',
      receiver_identifier: d.receiver_upi || d.receiver_identifier || '',
    }));
}

async function transactionsByReceiver(receiverUpi, limit = 500) {
  const store = await getStore();
  if (!store) {
    return [..._mem.txns.values()]
      .filter(t => t.receiver_upi === receiverUpi || t.receiver_identifier === receiverUpi)
      .sort((a, b) => (b.created_at || 0) - (a.created_at || 0))
      .slice(0, limit)
      .map(d => ({
        masked_id: d.masked_id,
        receiver: d.receiver_upi || d.receiver_identifier || '',
        amount: d.amount, risk_score: d.risk_score, status: d.status,
        flags: d.flags || d.triggered_rules || [],
        ai_summary: d.ai_summary || null,
        created_at: d.created_at,
        sender_account_no: d.sender_account_no || d.uid || '',
      }));
  }
  const docs = await store.queryDocs('transactions', [['receiver_upi', '==', receiverUpi]], null, limit);
  return docs
    .sort((a, b) => (b.created_at || 0) - (a.created_at || 0))
    .map(d => ({
      masked_id: d.masked_id,
      receiver: d.receiver_upi || d.receiver_identifier || '',
      amount: d.amount, risk_score: d.risk_score, status: d.status,
      flags: d.flags || d.triggered_rules || [],
      ai_summary: d.ai_summary || null,
      created_at: d.created_at,
      sender_account_no: d.sender_account_no || d.uid || '',
    }));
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

  const recvAcc = await findAccountByUpi(txn.receiver_upi || txn.receiver_identifier);
  const recvId = recvAcc && accountIdOf(recvAcc) !== txn.account_id ? accountIdOf(recvAcc) : null;

  if (!store) {
    txn.status = 'OVERRIDDEN';
    const acc = await getAccountById(txn.account_id);
    if (acc) Object.assign(acc, applyDebit(acc));
    if (recvId) { const r = await getAccountById(recvId); r.balance = +(r.balance + txn.amount).toFixed(2); }
    return { ok: true, masked_id: maskedId, status: 'OVERRIDDEN' };
  }
  await store.runTx(async (t) => {
    const snap = await t.get(`accounts/${txn.account_id}`);
    if (snap.exists) t.update(`accounts/${txn.account_id}`, applyDebit(snap.data()));
    if (recvId) {
      const rsnap = await t.get(`accounts/${recvId}`);
      if (rsnap.exists) t.update(`accounts/${recvId}`, { balance: +(rsnap.data().balance + txn.amount).toFixed(2), updated_at: Date.now() });
    }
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
  const n = randint(10, 14);
  let written = 0;

  for (let i = 0; i < n; i++) {
    const ts = now - rand(3700000, span);
    const risky = rng() < 0.06;
    let receiver, amount, status, score, flags;
    if (risky) {
      receiver = choice(SEED_RISKY_RECEIVERS);
      amount = +rand(5000, 25000).toFixed(2);
      status = 'BLOCKED';
      score = choice([70, 85, 100]);
      flags = ['VALUE_SPIKE', 'NETWORK_LAYERING', 'RECEIVER_REPUTATION'].slice(0, randint(1, 3));
    } else {
      receiver = choice(SEED_RECEIVERS);
      amount = +triangular(50, 900, 180).toFixed(2);
      if (rng() < 0.04) amount = +rand(1200, 3000).toFixed(2);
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
const NVIDIA_MODELS = ['meta/llama-3.1-8b-instruct', 'meta/llama-3.1-70b-instruct', 'mistralai/mistral-small-3.1-24b-instruct', 'qwen/qwen2.5-72b-instruct'];
const GROQ_URL = 'https://api.groq.com/openai/v1/chat/completions';
const GROQ_MODELS = ['openai/gpt-oss-120b', 'openai/gpt-oss-20b', 'llama-3.1-8b-instant'];
const GEMINI_MODELS = ['gemini-2.5-flash', 'gemini-2.5-flash-lite', 'gemini-2.0-flash-lite'];

function buildPrompt(maskedId, score, flags, ctx = {}) {
  let p = `You are an autonomous bank cyber-analyst for FraudGuard AI middleware.\n` +
    `A transaction ${maskedId} scored ${score}/100 risk and triggered rules: ${flags.length ? flags.join(', ') : 'none'}.\n`;
  if (ctx.amount != null) {
    p += `Context: amount=₹${ctx.amount}, avg_spend=₹${ctx.avg_spend ?? 'n/a'}, balance=₹${ctx.balance ?? 'n/a'}.\n`;
  }
  return p +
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

async function tryOpenAICompat(url, models, apiKey, provider, prompt, attempts) {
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
      if (!r.ok) throw new Error(`HTTP ${r.status}: ${(await r.text()).slice(0, 140)}`);
      const j = await r.json();
      const text = j.choices?.[0]?.message?.content || '';
      if (text.trim()) return { provider, model, report: text };
      attempts?.push({ provider, model, error: 'empty_completion' });
    } catch (e) {
      console.warn(`[${provider}] ${model} failed:`, e.message);
      attempts?.push({ provider, model, error: e.message });
    }
  }
  return null;
}

async function tryGemini(models, apiKey, prompt, attempts) {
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
      if (!r.ok) throw new Error(`HTTP ${r.status}: ${(await r.text()).slice(0, 140)}`);
      const j = await r.json();
      const text = (j.candidates?.[0]?.content?.parts || []).map(p => p.text || '').join('');
      if (text.trim()) return { provider: 'gemini', model, report: text };
      attempts?.push({ provider: 'gemini', model, error: 'empty_completion' });
    } catch (e) {
      console.warn(`[gemini] ${model} failed:`, e.message);
      attempts?.push({ provider: 'gemini', model, error: e.message });
    }
  }
  return null;
}

// Accepted env var names per provider (canonical + Netlify UI variants)
const AI_KEY_NAMES = {
  nvidia: ['NVIDIA_API_KEY', 'nvidia_api', 'NVIDIEA_API', 'nvidiea_api'],
  groq: ['GROQ_API_KEY', 'groq_api'],
  gemini: ['GEMINI_API_KEY', 'gemini_api'],
};
function aiKey(provider) {
  for (const n of AI_KEY_NAMES[provider]) {
    const v = envKey(n);
    if (v) return v;
  }
  return '';
}

async function generateReport(maskedId, score, flags, ctx = {}, opts = {}) {
  const prompt = buildPrompt(maskedId, score, flags, ctx);
  const attempts = [];
  const keys_present = {};
  for (const name of ['nvidia', 'groq', 'gemini']) keys_present[name] = !!aiKey(name);
  const all = [
    ['groq', () => tryOpenAICompat(GROQ_URL, GROQ_MODELS, aiKey('groq'), 'groq', prompt, attempts)],
    ['gemini', () => tryGemini(GEMINI_MODELS, aiKey('gemini'), prompt, attempts)],
    ['nvidia', () => tryOpenAICompat(NVIDIA_URL, NVIDIA_MODELS, aiKey('nvidia'), 'nvidia', prompt, attempts)],
  ];
  const chain = opts.force ? all.filter(([n]) => n === opts.force) : all;
  for (const [name, fn] of chain) {
    if (!aiKey(name)) continue;
    const res = await fn();
    if (res) { res.attempts = attempts; res.keys_present = keys_present; return res; }
    console.warn(`[cascade] ${name} exhausted — failing over`);
  }
  return {
    provider: 'offline', model: null,
    report: fallbackReport(maskedId, score, flags, 'all AI providers unreachable'),
    attempts, keys_present,
  };
}

// ── HTTP helpers ──
function json(statusCode, body) {
  return { statusCode, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }, body: JSON.stringify(body) };
}

function accountPayload(a, backend) {
  return {
    gmail: a.gmail, uid: a.uid, fake_account_no: a.uid, // uid aliases fake_account_no for UI compat
    sim_upi: a.sim_upi || simUpiOf(a.uid),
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

// ── Admin Control: full registry view ──
async function adminAccounts() {
  const store = await getStore();
  const pool = await listPool(store);
  const taken = pool.filter(p => p.claimed).length;

  let accounts;
  if (!store) {
    accounts = [..._mem.accounts.values()].map(a => ({ ...a }));
  } else {
    accounts = await store.queryDocs('accounts', [], null, 200);
  }
  const txCounts = {};
  for (const a of accounts) {
    const id = accountIdOf(a);
    const txns = await accountTxns(a.uid);
    txCounts[id] = {
      tx_count: txns.length,
      blocked_count: txns.filter(t => t.status === 'BLOCKED').length,
    };
  }
  const shaped = accounts.map(a => {
    const id = accountIdOf(a);
    const c = txCounts[id] || { tx_count: a.tx_count || 0, blocked_count: 0 };
    return {
      gmail: a.gmail, uid: a.uid, balance: +(+a.balance).toFixed(2),
      avg_spend: +(+a.avg_spend).toFixed(2), past_flags: a.past_flags || 0,
      risk_status: (a.past_flags || 0) >= 5 ? 'FLAGGED' : 'ACTIVE',
      account_age_days: a.account_age_days,
      tx_count: c.tx_count, blocked_count: c.blocked_count,
      created_at: a.created_at,
    };
  });
  const totals = {
    accounts: shaped.length,
    transactions: shaped.reduce((s, a) => s + a.tx_count, 0),
    blocked: shaped.reduce((s, a) => s + a.blocked_count, 0),
  };
  return { accounts: shaped, pool, pool_stats: { total: pool.length, taken, free: pool.length - taken }, totals };
}

module.exports = {
  getStore, storeMode, sha256, normGmail, envKey, genUid, genMaskedId, simUpiOf,
  getOrCreateAccount, findAccount, findAccountByUpi, getAccountById, accountIdOf,
  recordApproved, recordBlocked, recentTransactions,
  getTxnByMasked, overrideTxn, evaluate, RULES: RULE_DEFS, THRESHOLD,
  blockedCount, txnsSince, receiverStats, pseudoReceiverAgeDays,
  txnCount, seedHistory, accountTxns, adminAccounts, historyTransactions, transactionsByReceiver,
  generateReport, json, accountPayload, storeDebug,
};
