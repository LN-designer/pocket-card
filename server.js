// Tiny private page service: serves the menu only at /m/<secret token>, and only until the expiry time.
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');

const TOKEN = process.env.MENU_TOKEN || '';
const EXPIRES = Date.parse(process.env.MENU_EXPIRES || '2026-12-20T23:59:00+05:30');
// The menu is stored encrypted; the key lives only in the MENU_KEY environment variable.
const enc = fs.readFileSync(__dirname + '/menu.enc');
let menu = Buffer.from('Menu unavailable');
try {
  const d = crypto.createDecipheriv('aes-256-cbc', Buffer.from(process.env.MENU_KEY || '', 'hex'), enc.subarray(0, 16));
  menu = Buffer.concat([d.update(enc.subarray(16)), d.final()]);
} catch (e) { console.error('menu decrypt failed'); }
const closed = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex, nofollow, noarchive"><title>Menu closed</title></head><body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;text-align:center;padding:24px;font-family:system-ui,sans-serif;background:#16133F;color:#FBF6ED"><div><div style="font-size:44px;font-weight:800;color:#E8276E">Bar\'s closed.</div><p style="opacity:.8">This menu has expired. See you at the next chaos.</p></div></body></html>';

const base = {
  'X-Robots-Tag': 'noindex, nofollow, noarchive',
  'Cache-Control': 'no-store, max-age=0',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
};

function tokenOk(t) {
  if (!TOKEN || !t || t.length !== TOKEN.length) return false;
  return crypto.timingSafeEqual(Buffer.from(t), Buffer.from(TOKEN));
}

http.createServer((req, res) => {
  const path = (req.url || '/').split('?')[0];
  if (path === '/healthz') { res.writeHead(200, { ...base, 'Content-Type': 'text/plain' }); return res.end('ok expires=' + new Date(EXPIRES).toISOString() + ' expired=' + (Date.now() >= EXPIRES)); }
  const m = path.match(/\/([A-Za-z0-9_-]{8,64})\/?$/);
  if (path !== '/healthz') console.log('req', req.method, path.replace(/[A-Za-z0-9_-]{16,}/g, '<t>'));
  if (!m || !tokenOk(m[1])) { res.writeHead(404, { ...base, 'Content-Type': 'text/plain' }); return res.end('Not found'); }
  if (Date.now() >= EXPIRES) { res.writeHead(410, { ...base, 'Content-Type': 'text/html; charset=utf-8' }); return res.end(closed); }
  res.writeHead(200, { ...base, 'Content-Type': 'text/html; charset=utf-8' });
  return res.end(req.method === 'HEAD' ? undefined : menu);
}).listen(process.env.PORT || 10000);
