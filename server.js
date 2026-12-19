'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT) || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data', 'data.json');
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const ROOMS = ['general', 'code', 'games'];
const MAX_TEXT = 1000, HISTORY = 500, MAX_STORED = 20000, TOKEN_DAYS = 30;
const NAME_RE = /^[\p{L}\p{N}_.-]{2,20}$/u;

/* ---------- storage ---------- */
let db = { secret: '', users: {}, messages: [], settings: { approval: false } };
fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))); } catch (e) { /* first start */ }
if (!db.secret) db.secret = crypto.randomBytes(32).toString('hex');

let saveTimer = null;
function saveNow() {
  try { fs.writeFileSync(DATA_FILE + '.tmp', JSON.stringify(db)); fs.renameSync(DATA_FILE + '.tmp', DATA_FILE); }
  catch (e) { console.error('save failed:', e.message); }
}
function save() { clearTimeout(saveTimer); saveTimer = setTimeout(saveNow, 400); }
process.on('SIGTERM', () => { saveNow(); process.exit(0); });
process.on('SIGINT', () => { saveNow(); process.exit(0); });

/* ---------- users, passwords, tokens ---------- */
const DUMMY_SALT = '00'.repeat(16);
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const hashPwAsync = (pw, salt) => new Promise((resolve, reject) => {
  crypto.scrypt(pw, salt, 64, (err, key) => err ? reject(err) : resolve(key.toString('hex')));
});
async function checkPwAsync(pw, u) {
  if (!u) { await hashPwAsync(pw, DUMMY_SALT); return false; }
  const a = Buffer.from(await hashPwAsync(pw, u.salt), 'hex'), b = Buffer.from(u.hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function createUser(username, password, role, state) {
  const salt = crypto.randomBytes(16).toString('hex');
  const u = { id: 'u' + crypto.randomBytes(6).toString('hex'), username, salt, hash: hashPw(password, salt), role, state, tv: 1, ts: Date.now() };
  db.users[u.id] = u; save(); return u;
}
async function createUserAsync(username, password, role, state) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await hashPwAsync(password, salt);
  const u = { id: 'u' + crypto.randomBytes(6).toString('hex'), username, salt, hash, role, state, tv: 1, ts: Date.now() };
  db.users[u.id] = u; save(); return u;
}
const findByName = n => Object.values(db.users).find(u => u.username.toLowerCase() === String(n).toLowerCase());

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return body + '.' + crypto.createHmac('sha256', db.secret).update(body).digest('base64url');
}
function verify(t) {
  if (typeof t !== 'string') return null;
  const [body, sig] = t.split('.');
  if (!body || !sig) return null;
  const exp = crypto.createHmac('sha256', db.secret).update(body).digest('base64url');
  const A = Buffer.from(sig), B = Buffer.from(exp);
  if (A.length !== B.length || !crypto.timingSafeEqual(A, B)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    const u = db.users[p.uid];
    if (!u || p.exp < Date.now() || p.tv !== u.tv) return null;
    return u;
  } catch (e) { return null; }
}
const tokenFor = u => sign({ uid: u.id, tv: u.tv, exp: Date.now() + TOKEN_DAYS * 864e5 });

function ensureAdmin() {
  if (Object.values(db.users).some(u => u.role === 'admin')) return;
  const un = process.env.ADMIN_USERNAME, pw = process.env.ADMIN_PASSWORD;
  if (!un || !pw || !NAME_RE.test(un) || pw.length < 8) {
    console.error('First start: set ADMIN_USERNAME (2-20 letters/digits) and ADMIN_PASSWORD (8+ characters).');
    process.exit(1);
  }
  createUser(un, pw, 'admin', 'active');
  console.log('Admin account created:', un);
}
ensureAdmin();

/* ---------- rate limiting for HTTP ---------- */
const hits = new Map();
function limited(ip, max, windowMs) {
  const now = Date.now(); const h = hits.get(ip) || { n: 0, t: now };
  if (now - h.t > windowMs) { h.n = 0; h.t = now; }
  h.n++; hits.set(ip, h); return h.n > max;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (now - v.t > 120000) hits.delete(k); }, 60000).unref();
const clientIp = req => (TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '?';

/* ---------- HTTP ---------- */
const INDEX = fs.existsSync(path.join(__dirname, 'public', 'index.html')) ? path.join(__dirname, 'public', 'index.html') : path.join(__dirname, 'index.html');
function json(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function readJson(req, res, cb) {
  let size = 0, aborted = false; const chunks = [];
  req.on('data', c => {
    if (aborted) return;
    size += c.length;
    if (size > 10000) { aborted = true; json(res, 413, { error: 'حجم الطلب كبير جداً.' }); req.destroy(); }
    else chunks.push(c);
  });
  req.on('end', () => {
    if (aborted) return;
    let b; try { b = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch (e) { return json(res, 400, { error: 'طلب غير صالح.' }); }
    cb(b);
  });
}
async function register(req, res, b) {
  const un = String(b.username || '').trim(), pw = String(b.password || '');
  if (!NAME_RE.test(un)) return json(res, 400, { error: 'اسم المستخدم من 2 إلى 20 حرفاً (حروف وأرقام و _ . - فقط، بلا مسافات).' });
  if (pw.length < 6 || pw.length > 100) return json(res, 400, { error: 'كلمة المرور من 6 أحرف على الأقل.' });
  if (findByName(un)) return json(res, 409, { error: 'اسم المستخدم مستخدم من قبل.' });
  const u = await createUserAsync(un, pw, 'member', db.settings.approval ? 'pending' : 'active');
  pushUser(u);
  json(res, 200, { token: tokenFor(u) });
}
async function login(req, res, b) {
  const u = findByName(String(b.username || '').trim());
  const ok = await checkPwAsync(String(b.password || ''), u);
  if (!ok) return json(res, 401, { error: 'اسم المستخدم أو كلمة المرور غير صحيحة.' });
  json(res, 200, { token: tokenFor(u) });
}
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
    fs.readFile(INDEX, (err, data) => {
      if (err) { res.writeHead(500); return res.end('index.html missing'); }
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'self'; img-src 'self' data: blob:; media-src 'self' data: blob:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; frame-ancestors 'none'",
      });
      res.end(data);
    });
    return;
  }
  if (req.method === 'GET' && url.pathname === '/healthz') { res.writeHead(200); return res.end('ok'); }
  if (req.method === 'POST' && (url.pathname === '/api/register' || url.pathname === '/api/login')) {
    if (limited(clientIp(req), 12, 60000)) return json(res, 429, { error: 'محاولات كثيرة. انتظر دقيقة ثم أعد المحاولة.' });
    return readJson(req, res, b => Promise.resolve((url.pathname === '/api/login' ? login : register)(req, res, b)).catch(() => json(res, 500, { error: 'خطأ داخلي في الخادم.' })));
  }
  res.writeHead(404); res.end();
});

/* ---------- chat logic ---------- */
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 2 * 1024 * 1024 });
const sockets = new Set();
const dmParts = r => r.split(':').slice(1);
const dmRoom = (a, b) => 'dm:' + [a, b].sort().join(':');

function pubFor(v, u) {
  if (v.role === 'admin' || v.id === u.id) return { id: u.id, name: u.username, role: u.role, state: u.state };
  if (u.state === 'pending') return null;
  return { id: u.id, name: u.username, role: u.role, state: u.state === 'banned' ? 'banned' : 'active' };
}
function roomReadable(u, room) {
  if (ROOMS.includes(room)) return true;
  if (typeof room !== 'string' || !room.startsWith('dm:')) return false;
  const p = dmParts(room);
  if (p.length !== 2 || p[0] === p[1] || room !== dmRoom(p[0], p[1])) return false;
  if (!p.every(id => db.users[id])) return false;
  return p.includes(u.id) || u.role === 'admin';
}
function roomWritable(u, room) {
  if (!roomReadable(u, room)) return false;
  if (!room.startsWith('dm:')) return true;
  const p = dmParts(room);
  if (!p.includes(u.id)) return false;
  const other = db.users[p.find(x => x !== u.id)];
  return !!other && other.state === 'active';
}
function canSee(v, m) {
  if (v.state !== 'active' && v.role !== 'admin') return false;
  if (!roomReadable(v, m.room)) return false;
  if (v.role !== 'admin') { const a = db.users[m.uid]; if (a && a.state === 'banned') return false; }
  return true;
}
const onlineIds = () => [...new Set([...sockets].filter(s => s.uid).map(s => s.uid))];
function send(ws, o) { if (ws.readyState === 1) ws.send(JSON.stringify(o)); }
function each(fn) { for (const ws of sockets) { const u = ws.uid && db.users[ws.uid]; if (u) fn(ws, u); } }
function pushUser(u) { each((ws, v) => { const p = pubFor(v, u); if (p) send(ws, { type: 'user', user: p }); }); }
function pushPresence() { const o = { type: 'presence', online: onlineIds() }; each(ws => send(ws, o)); }
function sendInit(ws, u) {
  send(ws, {
    type: 'init',
    me: { id: u.id, name: u.username, role: u.role, state: u.state },
    users: Object.values(db.users).map(x => pubFor(u, x)).filter(Boolean),
    messages: db.messages.filter(m => canSee(u, m)).slice(-HISTORY),
    settings: db.settings,
    online: onlineIds(),
  });
}
function parseMentions(text) {
  const out = [], seen = new Set();
  for (const m of text.matchAll(/@([\p{L}\p{N}_.-]{2,20})/gu)) {
    const u = findByName(m[1]);
    if (u && u.state === 'active' && !seen.has(u.id)) { seen.add(u.id); out.push({ uid: u.id, name: u.username }); }
  }
  return out;
}

function handleSend(ws, u, d) {
  if (u.state !== 'active') return send(ws, { type: 'error', text: 'حسابك غير مفعّل بعد.' });
  if (!roomWritable(u, d.room)) return send(ws, { type: 'error', text: 'لا يمكنك الكتابة في هذه المحادثة.' });
  const now = Date.now();
  ws.times = (ws.times || []).filter(t => now - t < 10000);
  if (ws.times.length >= 15) return send(ws, { type: 'error', text: 'أنت ترسل بسرعة كبيرة. انتظر قليلاً.' });
  ws.times.push(now);
  let text = '', reply = null, fwd = false, mentions = [], media = null;
  if (typeof d.forward === 'string') {
    const src = db.messages.find(m => m.id === d.forward);
    if (!src || !canSee(u, src)) return send(ws, { type: 'error', text: 'تعذّرت إعادة التوجيه.' });
    text = src.text; media = src.media || null; fwd = true;
  } else {
    text = typeof d.text === 'string' ? d.text.trim().slice(0, MAX_TEXT) : '';
    if (d.media && typeof d.media === 'object' && typeof d.media.data === 'string') {
      const mt = d.media.type, md = d.media.data;
      if (mt === 'image' && /^data:image\/(jpeg|png|webp|gif);base64,/i.test(md) && md.length <= 1200000) {
        media = { type: 'image', data: md };
      } else if (mt === 'audio' && /^data:audio\/(webm|ogg|mp4|mpeg|aac|wav|x-m4a);base64,/i.test(md.split(';')[0] + ';base64,') && md.includes(';base64,') && md.length <= 1400000) {
        media = { type: 'audio', data: md };
      } else {
        return send(ws, { type: 'error', text: 'حجم أو نوع الملف غير مدعوم.' });
      }
    }
    if (!text && !media) return;
    mentions = text ? parseMentions(text) : [];
    if (typeof d.replyId === 'string') {
      const src = db.messages.find(m => m.id === d.replyId);
      if (src && src.room === d.room && canSee(u, src)) {
        const a = db.users[src.uid];
        const preview = src.text || (src.media ? (src.media.type === 'image' ? '📷 صورة' : '🎤 رسالة صوتية') : '');
        reply = { id: src.id, name: a ? a.username : 'عضو', text: preview.slice(0, 80) };
      }
    }
  }
  const m = { id: 'm' + crypto.randomBytes(7).toString('hex'), room: d.room, uid: u.id, text, ts: now, reply, fwd, mentions, media };
  db.messages.push(m);
  if (db.messages.length > MAX_STORED) db.messages.splice(0, db.messages.length - MAX_STORED);
  // Keep data.json compact by retaining full media payloads for the latest 250 media messages
  let mCount = 0;
  for (let i = db.messages.length - 1; i >= 0; i--) {
    if (db.messages[i].media) {
      mCount++;
      if (mCount > 250) { db.messages[i].media = null; if (!db.messages[i].text) db.messages[i].text = '⌛ انتهت صلاحية الوسائط'; }
    }
  }
  save();
  each((s, v) => { if (canSee(v, m)) send(s, { type: 'msg', m }); });
}

function handleDelete(ws, u, d) {
  const i = db.messages.findIndex(m => m.id === d.id);
  if (i < 0) return;
  const m = db.messages[i];
  if (!(u.role === 'admin' || (m.uid === u.id && u.state === 'active'))) return;
  db.messages.splice(i, 1); save();
  each((s, v) => { if (canSee(v, m)) send(s, { type: 'deleted', id: m.id }); });
}

function handleAdmin(ws, u, d) {
  if (u.role !== 'admin') return;
  if (d.type === 'setApproval') {
    db.settings.approval = !!d.value; save();
    each(s => send(s, { type: 'settings', settings: db.settings }));
  } else if (d.type === 'setState') {
    const t = db.users[d.uid];
    if (!t || t.role === 'admin' || !['active', 'banned'].includes(d.state)) return;
    const prev = t.state;
    t.state = d.state; save();
    pushUser(t);
    if (d.state === 'banned') {
      each((s, v) => { if (v.role !== 'admin') send(s, { type: 'purge_user', uid: t.id }); });
    } else if (d.state === 'active') {
      for (const s of sockets) if (s.uid === t.id) sendInit(s, t);
      if (prev === 'banned') each((s, v) => { if (v.id !== t.id && v.role !== 'admin') sendInit(s, v); });
    }
  } else if (d.type === 'resetPw') {
    const t = db.users[d.uid];
    const pw = String(d.password || '');
    if (!t || t.role === 'admin' || pw.length < 6 || pw.length > 100) return send(ws, { type: 'error', text: 'كلمة المرور من 6 أحرف على الأقل.' });
    const salt = crypto.randomBytes(16).toString('hex');
    hashPwAsync(pw, salt).then(hash => {
      t.salt = salt; t.hash = hash; t.tv++; save();
      for (const s of sockets) if (s.uid === t.id) s.close(4001, 'password reset');
      send(ws, { type: 'error', text: 'تم تغيير كلمة المرور. أبلغ العضو بها.' });
    }).catch(() => send(ws, { type: 'error', text: 'تعذّر تغيير كلمة المرور.' }));
  }
}

wss.on('connection', (ws, req) => {
  sockets.add(ws);
  ws.alive = true;
  ws.on('pong', () => { ws.alive = true; });
  const authTimer = setTimeout(() => { if (!ws.uid) ws.close(4000, 'auth timeout'); }, 5000);
  ws.on('message', raw => {
    let d; try { d = JSON.parse(raw.toString()); } catch (e) { return; }
    if (!d || typeof d.type !== 'string') return;
    if (!ws.uid) {
      if (d.type !== 'auth') return;
      const u = verify(d.token);
      if (!u) { send(ws, { type: 'authfail', text: 'انتهت الجلسة. سجّل الدخول من جديد.' }); return ws.close(4002, 'bad token'); }
      clearTimeout(authTimer); ws.uid = u.id;
      sendInit(ws, u); pushPresence();
      return;
    }
    const u = db.users[ws.uid];
    if (!u) return ws.close();
    if (d.type === 'send') handleSend(ws, u, d);
    else if (d.type === 'delete') handleDelete(ws, u, d);
    else if (d.type === 'typing') {
      if (u.state === 'active' && roomWritable(u, d.room)) each((s, v) => { if (s !== ws && canSee(v, { room: d.room, uid: u.id })) send(s, { type: 'typing', room: d.room, uid: u.id }); });
    } else handleAdmin(ws, u, d);
  });
  ws.on('close', () => { clearTimeout(authTimer); sockets.delete(ws); if (ws.uid) pushPresence(); });
  ws.on('error', () => {});
});
setInterval(() => { for (const ws of sockets) { if (!ws.alive) { ws.terminate(); continue; } ws.alive = false; ws.ping(); } }, 30000).unref();

server.listen(PORT, () => console.log('Chat running on port ' + PORT));
