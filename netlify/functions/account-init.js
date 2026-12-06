const L = require('./_lib');

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return L.json(204, {});
  let body = {};
  try { body = JSON.parse(event.body || '{}'); } catch (e) { return L.json(400, { ok: false, error: 'invalid_json' }); }
  try {
    const account = await L.getOrCreateAccount(body.gmail || '', body.uid || body.preferred_uid || null);
    const accountId = L.accountIdOf(account);
    // Brand-new account → seed deterministic UPI history so live features
    // (avg_spend, past_flags, receiver reputation, velocity) are real data.
    let seeded = 0;
    if ((await L.txnCount(accountId, account.uid)) === 0) {
      seeded = await L.seedHistory(account, accountId);
    }
    const backend = L.storeMode();
    const recent = await L.recentTransactions(accountId, account.uid, 15);
    const fresh = await L.getAccountById(accountId);
    return L.json(200, {
      ok: true,
      seeded_transactions: seeded,
      account: L.accountPayload(fresh || account, backend),
      recent_transactions: recent,
    });
  } catch (e) {
    return L.json(400, { ok: false, error: e.message });
  }
};
