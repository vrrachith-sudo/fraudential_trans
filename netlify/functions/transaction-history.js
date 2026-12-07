const L = require('./_lib');

// Transaction History endpoint — full live ledger for one account (sent + received).
exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return L.json(204, {});
  let body = {};
  try { body = JSON.parse(event.body || '{}'); } catch (e) { return L.json(400, { ok: false, error: 'invalid_json' }); }
  try {
    const ident = body.sender_gmail || body.uid || body.fake_account_no || '';
    const account = await L.findAccount(ident);
    if (!account) return L.json(404, { ok: false, error: 'account_not_found' });
    
    // Get sent transactions (where this account is sender)
    const sentTxns = await L.historyTransactions(account.uid, 500);
    
    // Get received transactions (where this account's UPI is receiver)
    const myUpi = account.sim_upi || L.simUpiOf(account.uid);
    const receivedTxns = await L.transactionsByReceiver(myUpi, 500);
    
    // Combine and deduplicate by masked_id
    const allTxns = new Map();
    for (const t of sentTxns) allTxns.set(t.masked_id, t);
    for (const t of receivedTxns) {
      if (!allTxns.has(t.masked_id)) allTxns.set(t.masked_id, t);
    }
    
    const combined = Array.from(allTxns.values())
      .sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
    
    const fresh = await L.getAccountById(L.accountIdOf(account));
    return L.json(200, {
      ok: true,
      account: L.accountPayload(fresh || account, L.storeMode()),
      transactions: combined,
    });
  } catch (e) {
    return L.json(400, { ok: false, error: e.message });
  }
};
