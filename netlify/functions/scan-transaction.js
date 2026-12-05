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

  const receiverUpi = (body.receiver_upi || '').trim();
  const accountId = L.accountIdOf(account);

  // ── Live feature computation — nothing hardcoded ──
  const now = Date.now();
  const accountAgeDays = Math.max(0, Math.floor((now - (account.created_at || now)) / 86400));
  const accountFlags = await L.blockedCount(accountId, account.uid);
  const txnsLastHour = await L.txnsSince(accountId, account.uid, now - 3600000);

  let receiverAgeDays, receiverFlags = 0, receiverTxns = 0;
  if (receiverUpi) {
    const rs = await L.receiverStats(receiverUpi);
    if (rs) {
      receiverAgeDays = Math.max(0, Math.floor((now - rs.first_seen) / 86400));
      receiverFlags = rs.blocked;
      receiverTxns = rs.txn_count;
    } else {
      receiverAgeDays = L.pseudoReceiverAgeDays(receiverUpi);
    }
  } else {
    receiverAgeDays = 365;
  }

  const avgSpend = parseFloat(body.avg_spend ?? account.avg_spend);
  const hops = parseInt(body.downstream_hops ?? account.downstream_hops, 10);
  const pastFlags = Math.max(parseInt(body.past_flags ?? 0, 10) || 0, accountFlags);
  if ('receiver_age_days' in body) receiverAgeDays = parseInt(body.receiver_age_days, 10);

  const features = {
    amount,
    avg_spend: +avgSpend.toFixed(2),
    balance: +(account.balance || 0).toFixed ? +(+account.balance).toFixed(2) : account.balance,
    downstream_hops: hops,
    account_age_days: accountAgeDays,
    account_flags: accountFlags,
    past_flags: pastFlags,
    receiver_age_days: receiverAgeDays,
    receiver_flags: receiverFlags,
    receiver_txns: receiverTxns,
    txns_last_hour: txnsLastHour,
  };

  const { score, flags, rules } = L.evaluate(features);
  const status = score <= L.THRESHOLD ? 'APPROVED' : 'BLOCKED';
  const maskedId = L.genMaskedId(account.uid);

  const txn = {
    masked_id: maskedId, uid: account.uid, account_id: accountId,
    sender_account_no: account.uid, receiver_upi: receiverUpi,
    amount, risk_score: score, status, flags,
    avg_spend_used: features.avg_spend, hops_used: hops,
    receiver_age_days: receiverAgeDays, receiver_flags: receiverFlags,
    account_flags: accountFlags, txns_last_hour: txnsLastHour,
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
    rules, features,
    ai_bypassed: status === 'APPROVED',
    sender: { gmail: account.gmail, uid: account.uid, fake_account_no: account.uid, sim_upi: L.accountPayload(account).sim_upi },
    receiver_upi: receiverUpi, amount,
    eval_time_ms: Date.now() - t0,
    account: L.accountPayload(fresh || account, L.storeMode()),
    recent_transactions: recent,
    sync_backend: L.storeMode(),
  });
};
