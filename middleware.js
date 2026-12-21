// Closes the whole site (page, icons and /api) behind a browser password prompt (HTTP Basic auth).
// Any user name works; the password is EDIT_PASSWORD from the Vercel project settings.
// Runs on Vercel as Routing Middleware (Node.js runtime) before every request.
import { next } from '@vercel/functions';
import crypto from 'node:crypto';

export const config = { matcher: '/:path*' };

function same(a, b) {
  const x = crypto.createHash('sha256').update(a).digest();
  const y = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(x, y);
}

function deny(text, status) {
  return new Response(text, {
    status: status || 401,
    headers: {
      'WWW-Authenticate': 'Basic realm="uni-board", charset="UTF-8"',
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store'
    }
  });
}

export default function middleware(request) {
  const password = process.env.EDIT_PASSWORD;
  if (!password) return new Response('Site password is not configured', { status: 503 });

  const auth = request.headers.get('authorization') || '';
  if (auth.startsWith('Basic ')) {
    let given = '';
    try {
      const decoded = Buffer.from(auth.slice(6), 'base64').toString('utf8');
      given = decoded.slice(decoded.indexOf(':') + 1);
    } catch (e) { /* bad header: treated as no password */ }
    if (given && same(given, password)) return next();
  }
  return deny('Нужен пароль');
}
