const L = require('./_lib');

// Transaction History endpoint — full live ledger for one account.
exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return L.json(204, {});
  let body = {};
  try { body = JSON.parse(event.body || '{}'); } catch (e) { return L.json(400, { ok: false, error: 'invalid_json' }); }
  try {
    const ident = body.sender_gmail || body.uid || body.fake_account_no || '';
    const account = await L.findAccount(ident);
    if (!account) return L.json(404, { ok: false, error: 'account_not_found' });
    const transactions = await L.historyTransactions(account.uid, 500);
    const fresh = await L.getAccountById(L.accountIdOf(account));
    return L.json(200, {
      ok: true,
      account: L.accountPayload(fresh || account, L.storeMode()),
      transactions,
    });
  } catch (e) {
    return L.json(400, { ok: false, error: e.message });
  }
};
