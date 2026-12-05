const L = require('./_lib');

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return L.json(204, {});
  const t0 = Date.now();
  let body = {};
  try { body = JSON.parse(event.body || '{}'); } catch (e) { return L.json(400, { ok: false, error: 'invalid_json' }); }

  const sender = body.sender_gmail || body.fake_account_no || body.uid || '';
  const account = await L.findAccount(sender);
  if (!account) return L.json(404, { ok: false, error: 'account_not_found — init an account first' });

  const amount = parseFloat(body.amount);
  if (!isFinite(amount) || amount <= 0) return L.json(400, { ok: false, error: 'amount_must_be_positive' });

  const avgSpend = parseFloat(body.avg_spend ?? account.avg_spend);
  const hops = parseInt(body.downstream_hops ?? account.downstream_hops, 10);
  const receiverAge = parseInt(body.receiver_age_days ?? account.account_age_days, 10);
  const pastFlags = parseInt(body.past_flags ?? account.past_flags, 10);
  const receiverUpi = (body.receiver_upi || '').trim();

  const { score, flags, rules } = L.evaluate(amount, avgSpend, hops, receiverAge, pastFlags);
  const status = score <= L.THRESHOLD ? 'APPROVED' : 'BLOCKED';
  const maskedId = L.genMaskedId(account.uid);
  const accountId = L.accountIdOf(account);

  const txn = {
    masked_id: maskedId, uid: account.uid, account_id: accountId,
    sender_account_no: account.uid, receiver_upi: receiverUpi,
    amount, risk_score: score, status, flags,
    avg_spend_used: avgSpend, hops_used: hops,
  };

  if (status === 'APPROVED') {
    await L.recordApproved(accountId, txn, amount);
  } else {
    await L.recordBlocked(accountId, txn);
  }

  const fresh = await L.getAccountById(accountId);
  const recent = await L.recentTransactions(accountId, account.uid, 8);
  return L.json(200, {
    ok: true, masked_id: maskedId, status, risk_score: score, flags,
    rules: rules.map(([code, desc, points]) => ({ code, desc, points })),
    ai_bypassed: status === 'APPROVED',
    sender: { gmail: account.gmail, uid: account.uid, fake_account_no: account.uid, sim_upi: L.accountPayload(account).sim_upi },
    receiver_upi: receiverUpi, amount,
    eval_time_ms: Date.now() - t0,
    account: L.accountPayload(fresh || account, L.getDb() ? 'firestore' : 'memory-fallback'),
    recent_transactions: recent,
    sync_backend: L.getDb() ? 'firestore' : 'memory-fallback',
  });
};
