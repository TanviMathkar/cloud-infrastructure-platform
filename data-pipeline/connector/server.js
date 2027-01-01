/* Canop Connector — Tanvi Mathkar's OWN storage connector service.
   Run on her own server/disk:  CANOP_API_KEY=change-me CANOP_DATA_DIR=/mnt/canop-30tb node server.js
   No GCP/AWS/Azure platform connection. Storage capacity (e.g. 30 TB) comes from her own disk/NAS.
   Endpoints: GET /health, POST /upload (chunked), GET /download/:id, GET /list, DELETE /delete/:id
   Auth: header  x-canop-api-key: <key>   (set via environment, never commit the key)
   Optional encryption at rest: CANOP_ENCRYPTION_KEY = 64 hex chars (32 bytes) for AES-256-GCM.
*/
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 8787;
const DATA_DIR = process.env.CANOP_DATA_DIR || path.join(__dirname, 'canop-data');
const API_KEY = process.env.CANOP_API_KEY || '';
const QUOTA_BYTES = Number(process.env.CANOP_QUOTA_BYTES || 30e12); // 30 TB design
const ENC_KEY = process.env.CANOP_ENCRYPTION_KEY ? Buffer.from(process.env.CANOP_ENCRYPTION_KEY, 'hex') : null;
fs.mkdirSync(DATA_DIR, { recursive: true });
const META = path.join(DATA_DIR, 'metadata.json');
const loadMeta = () => { try { return JSON.parse(fs.readFileSync(META, 'utf8')); } catch { return []; } };
const saveMeta = m => fs.writeFileSync(META, JSON.stringify(m, null, 2));

app.use((req, res, next) => { // CORS for the Canop website only
  res.setHeader('Access-Control-Allow-Origin', process.env.CANOP_ORIGIN || 'https://tanvimathkar.github.io');
  res.setHeader('Access-Control-Allow-Headers', 'content-type,x-canop-api-key,x-canop-filename,x-canop-chunk-index,x-canop-total-chunks,x-canop-upload-id');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.use((req, res, next) => {
  if (req.path === '/health' || req.path === '/analytics/visit' || req.path === '/analytics/visitor') return next(); // public visitor analytics; admin GET /analytics stays API-key protected
  if (!API_KEY || req.headers['x-canop-api-key'] !== API_KEY) return res.status(401).json({ error: 'Invalid API key' });
  next();
});
const usedBytes = () => loadMeta().reduce((a, f) => a + f.size, 0);

app.get('/health', (req, res) => res.json({
  ok: true, service: 'Canop Connector', version: '1.0.0',
  quotaBytes: QUOTA_BYTES, usedBytes: usedBytes(),
  freeBytes: QUOTA_BYTES - usedBytes(), encryptedAtRest: !!ENC_KEY
}));

// Chunked / resumable upload: send chunks with headers
// x-canop-upload-id, x-canop-chunk-index, x-canop-total-chunks, x-canop-filename
app.post('/upload', express.raw({ type: '*/*', limit: '64mb' }), (req, res) => {
  const uploadId = String(req.headers['x-canop-upload-id'] || crypto.randomUUID()).replace(/[^a-zA-Z0-9-]/g, '');
  const index = Number(req.headers['x-canop-chunk-index'] || 0);
  const total = Number(req.headers['x-canop-total-chunks'] || 1);
  const name = path.basename(String(req.headers['x-canop-filename'] || 'file.bin'));
  const partDir = path.join(DATA_DIR, '.parts', uploadId);
  fs.mkdirSync(partDir, { recursive: true });
  fs.writeFileSync(path.join(partDir, String(index)), req.body);
  const received = fs.readdirSync(partDir).length;
  if (received < total) return res.json({ ok: true, uploadId, received, total, complete: false });
  let data = Buffer.concat(Array.from({ length: total }, (_, i) => fs.readFileSync(path.join(partDir, String(i)))));
  if (usedBytes() + data.length > QUOTA_BYTES) return res.status(413).json({ error: '30 TB quota exceeded' });
  const checksum = crypto.createHash('sha256').update(data).digest('hex');
  const id = crypto.randomUUID();
  let iv = null;
  if (ENC_KEY) { iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv); data = Buffer.concat([c.update(data), c.final(), c.getAuthTag()]); }
  fs.writeFileSync(path.join(DATA_DIR, id), data);
  fs.rmSync(partDir, { recursive: true, force: true });
  const meta = loadMeta();


/* Secure login design for true multi-user auth on her own connector:
   Env: CANOP_USERNAME, CANOP_PASSWORD_SALT, CANOP_PASSWORD_HASH (SHA-256 hex of salt:password),
        CANOP_JWT_SECRET. POST /auth/login {username,password} -> {token, expiresIn}
   Token is an HMAC-SHA256 signed JWT-style token (15 min). Verify it in middleware for
   production multi-user use, in addition to / instead of the API key. Never commit secrets.
   Capacity: CANOP_QUOTA_BYTES supports any size — designed up to 1 PB (1000 TB),
   unlimited with own connector disk; actual storage = her connector server disk. */
app.post('/auth/login', express.json(), (req, res) => {
  const { username, password } = req.body || {};
  const salt = process.env.CANOP_PASSWORD_SALT || '';
  const expected = process.env.CANOP_PASSWORD_HASH || '';
  const hash = crypto.createHash('sha256').update(salt + ':' + String(password || '')).digest('hex');
  if (!expected || username !== process.env.CANOP_USERNAME || hash !== expected) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: username, exp: Math.floor(Date.now() / 1000) + 15 * 60 })).toString('base64url');
  const sig = crypto.createHmac('sha256', process.env.CANOP_JWT_SECRET || API_KEY).update(header + '.' + payload).digest('base64url');
  res.json({ token: header + '.' + payload + '.' + sig, expiresIn: 900 });
});
  const record = { id, name, size: data.length, checksum, encrypted: !!ENC_KEY, iv: iv ? iv.toString('hex') : null, version: meta.filter(f => f.name === name).length + 1, createdAt: new Date().toISOString() };
  meta.unshift(record); saveMeta(meta);
  res.json({ ok: true, complete: true, file: record });
});

app.get('/list', (req, res) => res.json({ files: loadMeta(), usedBytes: usedBytes(), quotaBytes: QUOTA_BYTES }));

app.get('/download/:id', (req, res) => {
  const f = loadMeta().find(x => x.id === req.params.id);
  if (!f) return res.status(404).json({ error: 'Not found' });
  let data = fs.readFileSync(path.join(DATA_DIR, f.id));
  if (f.encrypted) {
    const tag = data.subarray(data.length - 16); const body = data.subarray(0, data.length - 16);
    const d = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, Buffer.from(f.iv, 'hex')); d.setAuthTag(tag);
    data = Buffer.concat([d.update(body), d.final()]);
  }
  res.setHeader('Content-Disposition', `attachment; filename="${f.name}"`);
  res.send(data);
});

app.delete('/delete/:id', (req, res) => {
  const meta = loadMeta(); const f = meta.find(x => x.id === req.params.id);
  if (!f) return res.status(404).json({ error: 'Not found' });
  fs.rmSync(path.join(DATA_DIR, f.id), { force: true });
  saveMeta(meta.filter(x => x.id !== f.id));
  res.json({ ok: true, deleted: f.id });
});

/* Visitor analytics database + owner email notification.    POST /analytics/visit and POST /analytics/visitor (public, from analytics.js on all 7 sites)    GET /analytics and GET /analytics/export.csv (API-key protected, admin)    Records are stored in analytics.json in CANOP_DATA_DIR (swap for Postgres/SQLite if desired).    Email: set CANOP_NOTIFY_FORM_ENDPOINT (FormSubmit/Web3Forms) or CANOP_NOTIFY_WEBHOOK    (your SMTP relay) and CANOP_OWNER_EMAIL=tanvimathkar@gmail.com. Anonymous visitors'    email cannot be known unless they check in / sign in. */ const ANALYTICS = path.join(DATA_DIR, 'analytics.json'); const loadAnalytics = () => { try { return JSON.parse(fs.readFileSync(ANALYTICS, 'utf8')); } catch { return []; } }; const saveAnalytics = a => fs.writeFileSync(ANALYTICS, JSON.stringify(a.slice(-10000), null, 2)); async function notifyOwner(rec) {   const ep = process.env.CANOP_NOTIFY_FORM_ENDPOINT || process.env.CANOP_NOTIFY_WEBHOOK;   if (!ep || typeof fetch !== 'function') return;   try { await fetch(ep, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ ...rec, to: process.env.CANOP_OWNER_EMAIL || 'tanvimathkar@gmail.com', _subject: 'New ' + rec.type + ' on ' + (rec.site || 'Canop site'), message: 'Site: ' + rec.site + ' | Page: ' + rec.page + ' | Time: ' + rec.time + ' | Name: ' + (rec.name || '(anonymous)') + ' | Email: ' + (rec.email || '(not provided)') + ' | Referrer: ' + rec.referrer + ' | Device/browser: ' + rec.device + '/' + rec.browser }) }); } catch {} } function analyticsHandler(type) {   return async (req, res) => {     const b = req.body && typeof req.body === 'object' ? req.body : {};     const s = (v, n) => String(v || '').slice(0, n || 500);     const rec = { id: crypto.randomUUID(), type, receivedAt: new Date().toISOString(), site: s(b.site, 200), page: s(b.page), url: s(b.url, 1000), title: s(b.title, 300), time: s(b.time, 64) || new Date().toISOString(), referrer: s(b.referrer, 1000), device: s(b.device, 50), browser: s(b.browser, 50), language: s(b.language, 50), timezone: s(b.timezone, 100), screen: s(b.screen, 50), sessionId: s(b.sessionId, 100), visitorId: s(b.visitorId, 100), name: s(b.name, 200), email: s(b.email, 320), consent: !!b.consent };     const all = loadAnalytics(); all.push(rec); saveAnalytics(all);     if (rec.email || type === 'visitor') await notifyOwner(rec);     res.json({ ok: true, id: rec.id });   }; } app.post('/analytics/visit', express.json({ limit: '64kb' }), analyticsHandler('visit')); app.post('/analytics/visitor', express.json({ limit: '64kb' }), analyticsHandler('visitor')); app.get('/analytics', (req, res) => res.json({ ok: true, records: loadAnalytics() })); app.get('/analytics/export.csv', (req, res) => { const rows = loadAnalytics(); const cols = ['type','site','page','url','time','name','email','referrer','device','browser','language','timezone','sessionId','visitorId']; const q = v => '"' + String(v ?? '').replace(/"/g, '""') + '"'; res.setHeader('Content-Type', 'text/csv'); res.send(cols.join(',') + '
' + rows.map(r => cols.map(c => q(r[c])).join(',')).join('
')); }); app.listen(PORT, () => console.log(`Canop Connector listening on :${PORT}, data dir ${DATA_DIR}, quota ${QUOTA_BYTES} bytes`));


/* Payment webhook design — payments go directly to her own Razorpay/UPI/Stripe account.
   Free up to 60 GB; paid plans after that. Secret verification only on this server:
   Env: CANOP_PAYMENT_WEBHOOK_SECRET (Razorpay/Stripe webhook secret, never in browser).
   POST /payment/webhook  header x-razorpay-signature / stripe-signature
   Verify HMAC-SHA256 of the raw body, then mark the user's plan/quota as paid. */
app.post('/payment/webhook', express.raw({ type: '*/*' }), (req, res) => {
  const secret = process.env.CANOP_PAYMENT_WEBHOOK_SECRET || '';
  const signature = req.headers['x-razorpay-signature'] || req.headers['stripe-signature'] || '';
  const expected = crypto.createHmac('sha256', secret).update(req.body).digest('hex');
  if (!secret || signature !== expected) return res.status(401).json({ error: 'Invalid webhook signature' });
  const event = JSON.parse(req.body.toString('utf8'));
  // TODO: record payment, upgrade plan quota (100 GB / 500 GB / 1 TB / 10 TB / 30 TB / 1 PB)
  console.log('Verified payment webhook:', event.event || event.type);
  res.json({ ok: true });
});


/* Canop Payment Gateway (her own module): free up to 60 GB, paid plans after that.
   POST /payment/create-order {plan,amount,name} -> {orderId,status:'pending',upiIntent}
   POST /payment/verify {orderId,status} (admin/API-key) -> mark paid/failed
   POST /payment/webhook (above) verifies Razorpay/Stripe signatures if she later connects
   a licensed provider for cards. UPI/bank payments go directly to her account via
   CANOP_UPI_ID / bank details she configures. Card payments legally require a licensed
   payment gateway/bank. */
const ORDERS_FILE = path.join(DATA_DIR, 'orders.json');
const loadOrders = () => { try { return JSON.parse(fs.readFileSync(ORDERS_FILE, 'utf8')); } catch { return []; } };
app.post('/payment/create-order', express.json(), (req, res) => {
  const { plan, amount, name } = req.body || {};
  if (!plan || !(Number(amount) > 0)) return res.status(400).json({ error: 'plan and positive amount required' });
  const order = { id: 'CANOP-ORD-' + Date.now().toString(36).toUpperCase(), plan, amount: Number(amount), name: name || '', status: 'pending', createdAt: new Date().toISOString() };
  const orders = loadOrders(); orders.unshift(order); fs.writeFileSync(ORDERS_FILE, JSON.stringify(orders, null, 2));
  const upiId = process.env.CANOP_UPI_ID || '';
  const upiIntent = upiId ? `upi://pay?pa=${encodeURIComponent(upiId)}&pn=Canop%20Storage&am=${order.amount}&cu=INR&tn=${encodeURIComponent(order.id + ' ' + plan)}` : null;
  res.json({ orderId: order.id, status: order.status, upiIntent });
});
app.post('/payment/verify', express.json(), (req, res) => {
  const { orderId, status } = req.body || {};
  if (!['paid', 'failed', 'pending'].includes(status)) return res.status(400).json({ error: 'status must be paid/failed/pending' });
  const orders = loadOrders(); const order = orders.find(o => o.id === orderId);
  if (!order) return res.status(404).json({ error: 'Order not found' });
  order.status = status; order.verifiedAt = new Date().toISOString();
  fs.writeFileSync(ORDERS_FILE, JSON.stringify(orders, null, 2));
  res.json({ ok: true, order });
});
