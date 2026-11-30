// HTTP API for the app: POST /api  { action, token, ... }
import { handle, runTick, tickSecretOk, VERSION } from '../lib/core.mjs';

const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
});

export default async (req) => {
  const url = new URL(req.url);
  if (req.method === 'GET') {
    const secret = url.searchParams.get('tick');
    if (secret) {
      if (!(await tickSecretOk(secret))) return json({ ok: false }, 403);
      return json({ ok: true, ...(await runTick()) });
    }
    return json({ ok: true, app: 'nochechut', version: VERSION });
  }
  if (req.method !== 'POST') return json({ ok: false, error: 'method' }, 405);
  let body;
  try { body = await req.json(); } catch (e) { return json({ ok: false, error: 'בקשה לא תקינה' }, 400); }
  try {
    return json({ ok: true, data: await handle(body) });
  } catch (e) {
    if (!e.code) console.error(e);
    return json({ ok: false, error: e.message || String(e), code: e.code || '' });
  }
};

export const config = { path: '/api' };
