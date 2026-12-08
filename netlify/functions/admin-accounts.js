const L = require('./_lib');

// Admin Control endpoint — UID pool claim status + every account + totals.
exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return L.json(204, {});
  try {
    const data = await L.adminAccounts();
    return L.json(200, { ok: true, sync_backend: L.storeMode(), firebase_project: (process.env.FIREBASE_PROJECT_ID || '').trim() || null, store_debug: L.storeDebug(), ...data });
  } catch (e) {
    return L.json(500, { ok: false, error: e.message });
  }
};
