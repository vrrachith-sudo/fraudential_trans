const L = require('./_lib');

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return L.json(204, {});
  let body = {};
  try { body = JSON.parse(event.body || '{}'); } catch (e) { return L.json(400, { ok: false, error: 'invalid_json' }); }
  try {
    const account = await L.getOrCreateAccount(body.gmail || '');
    const backend = L.getDb() ? 'firestore' : 'memory-fallback';
    const recent = await L.recentTransactions(L.accountIdOf(account), account.uid, 15);
    return L.json(200, { ok: true, account: L.accountPayload(account, backend), recent_transactions: recent });
  } catch (e) {
    return L.json(400, { ok: false, error: e.message });
  }
};
