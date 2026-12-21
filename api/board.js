// Shared board storage for uni-board.
// GET  /api/board          -> { data, updatedAt }   (anyone can read)
// PUT  /api/board          -> saves { rows, events, seen, mig }, needs EDIT_PASSWORD: the site's Basic auth login
//                              (sent by the browser automatically) or header x-edit-password
// POST /api/board?check=1  -> { ok: true } if the password is right (used by the login form)
// Storage: Upstash Redis REST API. Vercel's Upstash integration sets KV_REST_API_URL / KV_REST_API_TOKEN
// (older setups use UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN).

import crypto from 'node:crypto';

const KEY = 'uni-board:board';
const MAX_BYTES = 2 * 1024 * 1024;

// Vercel may add a custom prefix to the integration's variables (e.g. STORAGE_KV_REST_API_URL), so match by suffix.
function findEnv(suffixes) {
  const names = Object.keys(process.env);
  for (const sfx of suffixes) {
    const n = names.find(k => k === sfx || k.endsWith('_' + sfx));
    if (n && process.env[n]) return process.env[n];
  }
  return undefined;
}

function env() {
  return {
    url: findEnv(['KV_REST_API_URL', 'UPSTASH_REDIS_REST_URL']),
    token: findEnv(['KV_REST_API_TOKEN', 'UPSTASH_REDIS_REST_TOKEN']),
    password: process.env.EDIT_PASSWORD
  };
}

// names only (never values) of variables that look like storage settings, to debug a missing connection
function storageVarNames() {
  return Object.keys(process.env).filter(k => /KV_|REDIS|UPSTASH/.test(k)).sort();
}

async function redis(cmd) {
  const { url, token } = env();
  const r = await fetch(url, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd)
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error('redis: ' + (j.error || r.status));
  return j.result;
}

function passwordOk(given) {
  const real = env().password;
  if (!real || typeof given !== 'string' || !given) return false;
  const a = crypto.createHash('sha256').update(given).digest();
  const b = crypto.createHash('sha256').update(real).digest();
  return crypto.timingSafeEqual(a, b);
}

function basicPassword(header) {
  if (typeof header !== 'string' || !header.startsWith('Basic ')) return '';
  try {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    return decoded.slice(decoded.indexOf(':') + 1);
  } catch (e) { return ''; }
}

function validBoard(b) {
  return b && typeof b === 'object' && Array.isArray(b.rows) && Array.isArray(b.events) &&
    b.rows.every(r => r && typeof r === 'object' && typeof r.id === 'string') &&
    b.events.every(e => e && typeof e === 'object' && typeof e.id === 'string' && typeof e.date === 'string');
}

function send(res, status, obj) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}

async function readBody(req) {
  if (req.body !== undefined) return typeof req.body === 'string' ? JSON.parse(req.body || 'null') : req.body;
  let size = 0; const chunks = [];
  for await (const c of req) { size += c.length; if (size > MAX_BYTES) throw new Error('too large'); chunks.push(c); }
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || 'null');
}

export default async function handler(req, res) {
  const { url, token, password } = env();
  if (!url || !token) return send(res, 503, { error: 'storage-not-configured', found: storageVarNames(), hasPassword: !!password });

  try {
    if (req.method === 'GET') {
      const raw = await redis(['GET', KEY]);
      if (!raw) return send(res, 200, { data: null, updatedAt: null });
      const stored = JSON.parse(raw);
      return send(res, 200, { data: stored.data, updatedAt: stored.updatedAt });
    }

    if (req.method === 'POST' || req.method === 'PUT') {
      if (!password) return send(res, 503, { error: 'password-not-configured' });
      if (!passwordOk(req.headers['x-edit-password']) && !passwordOk(basicPassword(req.headers.authorization)))
        return send(res, 401, { error: 'bad-password' });
      if (req.method === 'POST') return send(res, 200, { ok: true });

      let body;
      try { body = await readBody(req); } catch (e) { return send(res, 400, { error: 'bad-body' }); }
      if (!validBoard(body)) return send(res, 400, { error: 'bad-board' });
      const data = { rows: body.rows, events: body.events, seen: Array.isArray(body.seen) ? body.seen : [], mig: body.mig || 0 };
      const updatedAt = new Date().toISOString();
      const value = JSON.stringify({ data, updatedAt });
      if (Buffer.byteLength(value) > MAX_BYTES) return send(res, 413, { error: 'too-large' });
      await redis(['SET', KEY, value]);
      return send(res, 200, { ok: true, updatedAt });
    }

    res.setHeader('Allow', 'GET, PUT, POST');
    return send(res, 405, { error: 'method-not-allowed' });
  } catch (e) {
    return send(res, 500, { error: 'server-error' });
  }
}
