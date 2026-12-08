const L = require('./_lib');

// Returns the full forensic report as JSON; the frontend animates it token-by-token
// so the "live typing" effect is preserved without SSE (Netlify functions are
// request/response). Only masked_id + score + flags are accepted — zero PII.
exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return L.json(204, {});
  let body = {};
  try { body = JSON.parse(event.body || '{}'); } catch (e) { return L.json(400, { ok: false, error: 'invalid_json' }); }

  const maskedId = (body.masked_id || '').trim();
  const score = parseInt(body.risk_score, 10) || 0;
  const flags = Array.isArray(body.flags) ? body.flags : [];
  if (!maskedId) return L.json(400, { ok: false, error: 'masked_id_required' });

  // Tiny numeric context only — amount/avg/balance, no PII, keeps tokens cheap
  const ctx = {};
  for (const k of ['amount', 'avg_spend', 'balance']) {
    const v = parseFloat(body[k]);
    if (isFinite(v)) ctx[k] = v;
  }

  const t0 = Date.now();
  const force = ['groq', 'gemini', 'nvidia'].includes(body.force_provider) ? body.force_provider : null;
  const result = await L.generateReport(maskedId, score, flags, ctx, { force });
  return L.json(200, {
    ok: true, masked_id: maskedId, risk_score: score, flags,
    provider: result.provider, model: result.model,
    report: result.report, gen_time_ms: Date.now() - t0,
    attempts: result.attempts || [], keys_present: result.keys_present || {},
  });
};
