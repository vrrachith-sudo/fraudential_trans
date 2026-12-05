const L = require('./_lib');

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return L.json(204, {});
  let body = {};
  try { body = JSON.parse(event.body || '{}'); } catch (e) { return L.json(400, { ok: false, error: 'invalid_json' }); }
  const maskedId = (body.masked_id || '').trim();
  if (!maskedId) return L.json(400, { ok: false, error: 'masked_id_required' });
  try {
    const result = await L.overrideTxn(maskedId);
    if (!result.ok) return L.json(400, result);
    return L.json(200, result);
  } catch (e) {
    return L.json(500, { ok: false, error: e.message });
  }
};
