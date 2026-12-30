/**
 * StrangerChat — anonymous random 1-to-1 text chat (TwoStranger-style)
 * Improvements over the original concept:
 *  - Real reporting flow: reason + details + conversation snapshot sent ONLY when a user reports.
 *  - Transparent enforcement ladder (auto-ban thresholds below) + manual admin moderation.
 *  - Block = never matched with that person again (persisted server-side).
 *  - Message safety filters: personal-data (email/phone) blocked, spam-link limits, minor-safety.
 *  - Rate limits on messages / skips to stop floods and bots.
 *
 * Identity model (no accounts, like the original):
 *  - visitorId: random UUID the browser stores (localStorage). This is what reports/bans attach to.
 *  - sessionId: per-tab random ID, used only for matching.
 *  - ipHash + uaHash: salted hashes (never raw IP stored) so bans also stick if a banned
 *    visitor clears storage and comes back from the same network/device. See README — for
 *    production, also rotate BAN_SALT and consider a server-issued signed "trust pass".
 */
const express = require('express');
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const BAN_SALT = process.env.BAN_SALT || 'change-this-salt-in-production';
const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');

fs.mkdirSync(DATA_DIR, { recursive: true });

// ---------------------------------------------------------------- DB (JSON file, atomic writes)
// Replace with Postgres/Redis when you scale — the shape (reports/bans/blocks) maps 1:1.
let db = { reports: [], bans: [], blocks: [], counters: { chatsToday: 0, date: todayKey() } };
try {
  if (fs.existsSync(DB_PATH)) db = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
} catch (e) { console.error('DB load failed, starting fresh:', e.message); }
if (!db.counters || db.counters.date !== todayKey()) db.counters = { chatsToday: 0, date: todayKey() };
if (!Array.isArray(db.letters)) db.letters = []; // Next letters (7-day expiry)

let saveTimer = null;
function saveDb() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try {
      const tmp = DB_PATH + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
      fs.renameSync(tmp, DB_PATH);
    } catch (e) { console.error('DB save failed:', e.message); }
  }, 250);
}
function todayKey() { return new Date().toISOString().slice(0, 10); }
function rollDay() { if (db.counters.date !== todayKey()) { db.counters = { chatsToday: 0, date: todayKey() }; saveDb(); } }

// ---------------------------------------------------------------- helpers
function sha(str) { return crypto.createHash('sha256').update(str).digest('hex'); }
function h16(str) { return sha(str).slice(0, 16); }
function shortId(id) { return String(id || '').slice(0, 8); }
function anonLabel(visitorId) { return '#' + sha('anon' + visitorId).slice(0, 4).toUpperCase(); }
function getIp(socket) {
  const h = socket.handshake.headers;
  const fwd = h['cf-connecting-ip'] || h['x-forwarded-for'] || '';
  if (fwd) return String(fwd).split(',')[0].trim();
  return socket.handshake.address || '';
}
function flagEmoji(code) {
  if (!code || code === 'XX') return '🌍';
  try {
    return code.toUpperCase().replace(/./g, c => String.fromCodePoint(127397 + c.charCodeAt(0)));
  } catch { return '🌍'; }
}

// ---------------------------------------------------------------- safety filters
// Keep these lists deliberately small and reviewable; extend in config below for production.
const CRITICAL_MINOR_PATTERNS = [
  /(\bchild\b|\bminor\b|\bunderage\b|\bunder\s*18\b|\bteen\b|\b12\s*[- ]?16\b).{0,40}\b(sex|nude|naked|porn|pic|photo|meet)\b/i,
  /\b(sex|nude|naked|porn).{0,40}(\bchild\b|\bminor\b|\bunderage\b|\bunder\s*18\b)/i,
  /(طفل|قاصر|تحت\s*18|اقل\s*من\s*18).{0,40}(جنس|عر[يى]|صور|مقابلة)/i,
  /(جنس|عر[يى]).{0,40}(طفل|قاصر)/i,
];
const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i;
const PHONE_RE = /(?:\+\d{1,3}[\s-]?)?(?:\d[\s-]?){8,15}/; // loose; checked only when digits are plentiful
const LINK_RE = /(https?:\/\/|www\.)[^\s]+/gi;
const PROFANITY = [/\bfuck(ing|er)?\b/i, /\bshit\b/i, /\bbitch\b/i, /لعنة/i, /كس/i, /شرموط/i, /عاهرة/i];

function hasPersonalData(text) {
  if (!text) return false;
  if (EMAIL_RE.test(text)) return true;
  const digits = (text.match(/\d/g) || []).length;
  // Require lots of digits + separators/spacing pattern to avoid blocking "I am 25 years old"
  if (digits >= 10 && PHONE_RE.test(text) && /[\s\-+]/.test(text.replace(/\d/g, ''))) return true;
  return false;
}
function censorProfanity(text) {
  let out = text, hit = false;
  for (const re of PROFANITY) { if (re.test(out)) { hit = true; out = out.replace(new RegExp(re.source, 'gi'), '***'); } }
  return { text: out, hit };
}

// ---------------------------------------------------------------- enforcement ladder
const REPORT_REASONS = {
  minor_safety:   { critical: true },
  sexual_unwanted:{},
  harassment:     {},
  hate_speech:    {},
  threats:        {},
  spam_scam:      {},
  personal_data:  {},
  impersonation:  {},
  self_harm:      {},
  other:          {},
};
function activeBanFor(user) {
  const now = Date.now();
  return db.bans.find(b => (!b.until || b.until > now) &&
    (b.visitorId === user.visitorId || b.fpHash === user.fpHash)) || null;
}
function distinctReporters24h(visitorId, since) {
  const s = new Set(db.reports.filter(r => r.reportedVisitorId === visitorId && r.createdAt >= since).map(r => r.reporterVisitorId));
  return s.size;
}
/**
 * Decide a ban after a new report. Returns {action, ban} where action is human-readable EN key.
 * Ladder:
 *  - minor_safety            -> instant 30-day ban (treated as permanent until reviewed if repeated)
 *  - 3 distinct reporters/24h -> 24h ban
 *  - 5 distinct reporters/7d  -> 7-day ban
 *  - 2nd critical report      -> permanent ban
 *  - any prior ban + new report from a new person -> escalate x7
 */
function evaluateAutoBan(report) {
  const now = Date.now();
  const vid = report.reportedVisitorId;
  const priorBans = db.bans.filter(b => b.visitorId === vid).length;
  const in24h = distinctReporters24h(vid, now - 24 * 3600e3);
  const in7d = distinctReporters24h(vid, now - 7 * 24 * 3600e3);

  let hours = 0, reason = '';
  if (report.reason === 'minor_safety') {
    const priorCritical = db.reports.filter(r => r.reportedVisitorId === vid && r.reason === 'minor_safety').length;
    hours = priorCritical >= 2 ? null : 24 * 30; reason = 'auto:minor_safety';
  } else if (in24h >= 3) { hours = 24; reason = 'auto:3_reports_24h'; }
  else if (in7d >= 5) { hours = 24 * 7; reason = 'auto:5_reports_7d'; }
  else if (priorBans >= 1 && in7d >= 2) { hours = 24 * 7; reason = 'auto:repeat_after_ban'; }
  else if (priorBans >= 2 && in7d >= 1) { hours = null; reason = 'auto:repeated_bans'; }
  if (!hours && hours !== null) return null;
  if (!reason) return null;

  const existing = activeBanFor({ visitorId: vid, fpHash: report.reportedFpHash });
  // Critical/permanent overrides a short active ban; otherwise don't stack duplicates.
  if (existing && !(hours === null && existing.until) && !report.reason.includes('minor')) return null;

  const ban = {
    id: crypto.randomUUID(), visitorId: vid,
    ipHash: report.reportedIpHash, fpHash: report.reportedFpHash,
    reason, createdBy: 'auto', reportId: report.id,
    createdAt: now, until: hours === null ? null : now + hours * 3600e3,
  };
  db.bans.push(ban); saveDb();
  return ban;
}

// ---------------------------------------------------------------- express + io
const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });
app.use(express.json({ limit: '256kb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ---- Next letters (leave a letter for the next stranger; pass it on or keep it)
function pruneLetters() {
  const cut = Date.now() - 7 * 24 * 3600e3;
  const before = db.letters.length;
  db.letters = db.letters.filter(l => l.createdAt >= cut);
  if (db.letters.length !== before) saveDb();
}
function takeNextLetter(visitorId) {
  pruneLetters();
  const pool = db.letters.filter(l => l.authorVisitorId !== visitorId && !(l.seenBy || []).includes(visitorId));
  if (!pool.length) return null;
  const letter = pool[Math.floor(Math.random() * pool.length)];
  letter.seenBy = letter.seenBy || []; letter.seenBy.push(visitorId); saveDb();
  return letter;
}
const publicLetter = l => l ? ({ id: l.id, text: l.text, country: l.country, createdAt: l.createdAt }) : null;
app.post('/api/letters', (req, res) => {
  const { visitorId, text, countryCode } = req.body || {};
  let clean = String(text || '').slice(0, 1000).trim();
  if (!visitorId || !clean) return res.status(400).json({ error: 'empty' });
  if (hasPersonalData(clean)) return res.status(400).json({ error: 'personal_data' });
  clean = censorProfanity(clean).text;
  const cc = /^[A-Z]{2}$/.test(String(countryCode || '').toUpperCase()) ? String(countryCode).toUpperCase() : 'XX';
  const letter = { id: crypto.randomUUID(), authorVisitorId: String(visitorId).slice(0,80), text: clean, country: cc, createdAt: Date.now(), seenBy: [String(visitorId).slice(0,80)] };
  db.letters.push(letter); saveDb();
  res.json({ ok: true, id: letter.id });
});
app.get('/api/letters/next', (req, res) => {
  res.json({ letter: publicLetter(takeNextLetter(String(req.query.visitorId || ''))) });
});
app.post('/api/letters/:id/pass', (req, res) => {
  const vid = String((req.body || {}).visitorId || '');
  const l = db.letters.find(x => x.id === req.params.id);
  if (l) { l.seenBy = l.seenBy || []; if (!l.seenBy.includes(vid)) l.seenBy.push(vid); saveDb(); }
  res.json({ letter: publicLetter(takeNextLetter(vid)) });
});
app.post('/api/letters/:id/keep', (req, res) => {
  db.letters = db.letters.filter(x => x.id !== req.params.id); saveDb();
  res.json({ ok: true });
});

app.get('/api/stats', (req, res) => {
  rollDay();
  res.json({ online: io.engine.clientsCount, queued: queue.length, chatsToday: db.counters.chatsToday });
});

// ---- admin API
const adminTokens = new Map(); // token -> expiry
function adminAuth(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '') || (req.headers['x-admin-token'] || '');
  if (token && adminTokens.get(token) && adminTokens.get(token) > Date.now()) return next();
  return res.status(401).json({ error: 'unauthorized' });
}
app.post('/api/admin/login', (req, res) => {
  if ((req.body || {}).password !== ADMIN_PASSWORD) return res.status(401).json({ error: 'wrong password' });
  const token = crypto.randomBytes(24).toString('hex');
  adminTokens.set(token, Date.now() + 24 * 3600e3);
  res.json({ token });
});
app.get('/api/admin/overview', adminAuth, (req, res) => {
  rollDay();
  const now = Date.now();
  res.json({
    online: io.engine.clientsCount, queued: queue.length,
    activeChats: rooms.size, chatsToday: db.counters.chatsToday,
    reportsPending: db.reports.filter(r => r.status === 'pending').length,
    reportsToday: db.reports.filter(r => r.createdAt > now - 24 * 3600e3).length,
    bansActive: db.bans.filter(b => !b.until || b.until > now).length,
  });
});
app.get('/api/admin/reports', adminAuth, (req, res) => {
  let list = [...db.reports].sort((a, b) => b.createdAt - a.createdAt);
  if (req.query.status) list = list.filter(r => r.status === req.query.status);
  res.json(list.slice(0, 200));
});
app.patch('/api/admin/reports/:id', adminAuth, (req, res) => {
  const r = db.reports.find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: 'not found' });
  if (['pending', 'actioned', 'dismissed'].includes(req.body.status)) r.status = req.body.status;
  r.adminNote = String(req.body.adminNote || r.adminNote || '').slice(0, 500);
  saveDb(); res.json(r);
});
app.get('/api/admin/bans', adminAuth, (req, res) => res.json([...db.bans].sort((a, b) => b.createdAt - a.createdAt)));
app.post('/api/admin/bans', adminAuth, (req, res) => {
  const { visitorId, durationHours, reason, reportId } = req.body || {};
  let vid = visitorId;
  let meta = {};
  if (reportId) { const r = db.reports.find(x => x.id === reportId); if (r) { vid = r.reportedVisitorId; meta = r; } }
  if (!vid) return res.status(400).json({ error: 'visitorId or reportId required' });
  const now = Date.now();
  const ban = {
    id: crypto.randomUUID(), visitorId: vid,
    ipHash: meta.reportedIpHash || '', fpHash: meta.reportedFpHash || '',
    reason: String(reason || 'manual'), createdBy: 'admin', reportId: reportId || null,
    createdAt: now, until: (durationHours === null || durationHours === undefined || durationHours === 'permanent')
      ? null : now + Number(durationHours) * 3600e3,
  };
  db.bans.push(ban); saveDb();
  kickBannedVisitor(vid, ban);
  res.json(ban);
});
app.delete('/api/admin/bans/:id', adminAuth, (req, res) => {
  db.bans = db.bans.filter(b => b.id !== req.params.id); saveDb(); res.json({ ok: true });
});
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));

// ---------------------------------------------------------------- matching state
const queue = [];                 // socketIds waiting
const users = new Map();          // socketId -> user
const rooms = new Map();          // roomId -> room
const lastRoomBySocket = new Map(); // socketId -> {roomId, partnerVisitorId, endedAt} (allows post-chat reports)
const recentPartners = new Map(); // visitorId -> Map(partnerVisitorId -> pairedAt) (memory; prevents instant re-match loops only)

function rememberPair(aVid, bVid) {
  for (const [x, y] of [[aVid, bVid], [bVid, aVid]]) {
    if (!recentPartners.has(x)) recentPartners.set(x, new Map());
    const s = recentPartners.get(x); s.set(y, Date.now());
    if (s.size > 20) s.delete(s.keys().next().value);
  }
}
function isBlockedBetween(aVid, bVid) {
  return db.blocks.some(b => (b.from === aVid && b.to === bVid) || (b.from === bVid && b.to === aVid));
}
function pairScore(a, b) {
  let score = 0;
  const overlap = (a.interests || []).filter(i => (b.interests || []).includes(i)).length;
  score += overlap * 10;
  if (a.country !== 'XX' && a.country === b.country) score += 3;
  score -= Math.abs((a.joinedAt || 0) - (b.joinedAt || 0)) / 60000; // prefer similar wait times
  return score;
}
function canPair(a, b) {
  if (!a || !b || a.socketId === b.socketId) return false;
  if (a.visitorId && a.visitorId === b.visitorId) return false; // same browser/tab identity
  if (isBlockedBetween(a.visitorId, b.visitorId)) return false;
  const pairedAt = (recentPartners.get(a.visitorId) || new Map()).get(b.visitorId);
  if (pairedAt && Date.now() - pairedAt < 2 * 60e3) return false; // no instant re-match after a skip (2 min)
  // Same-country preference is a "try first" rule, enforced in pass 1 of tryMatch.
  return true;
}
function tryMatch() {
  let guard = 0;
  while (queue.length >= 2 && guard++ < 500) {
    const waiting = queue.map(id => users.get(id)).filter(Boolean);
    if (waiting.length < 2) return;
    let best = null;
    // Pass 1: honor same-country-first requests. Pass 2: anyone.
    for (const pass of [1, 2]) {
      for (let i = 0; i < waiting.length; i++) {
        for (let j = i + 1; j < waiting.length; j++) {
          const a = waiting[i], b = waiting[j];
          if (!canPair(a, b)) continue;
          if (pass === 1) {
            const wantsSame = a.preferSameCountry || b.preferSameCountry;
            if (wantsSame && !(a.country !== 'XX' && a.country === b.country)) continue;
          }
          const s = pairScore(a, b);
          if (!best || s > best.score) best = { a, b, score: s };
        }
      }
      if (best) break;
    }
    if (!best) return;
    createRoom(best.a, best.b);
  }
}
function createRoom(a, b) {
  removeFromQueue(a.socketId); removeFromQueue(b.socketId);
  const roomId = crypto.randomUUID();
  const room = { id: roomId, a: a.socketId, b: b.socketId, aVid: a.visitorId, bVid: b.visitorId, createdAt: Date.now(), game: null, linkStrikes: { a: 0, b: 0 }, wrote: { a: false, b: false } };
  rooms.set(roomId, room);
  a.roomId = roomId; b.roomId = roomId;
  rememberPair(a.visitorId, b.visitorId);
  rollDay(); db.counters.chatsToday++; saveDb();
  const payloadFor = (me, partner) => ({
    roomId,
    partner: {
      country: partner.showCountry ? partner.country : 'XX',
      flag: partner.showCountry ? flagEmoji(partner.country) : '🌍',
      label: partner.showCountry && partner.country !== 'XX' ? partner.country : null,
      anonymousId: anonLabel(partner.visitorId),
      commonInterests: (me.interests || []).filter(i => (partner.interests || []).includes(i)),
    },
  });
  io.to(a.socketId).emit('matched', payloadFor(a, b));
  io.to(b.socketId).emit('matched', payloadFor(b, a));
}
function removeFromQueue(socketId) {
  const i = queue.indexOf(socketId);
  if (i >= 0) queue.splice(i, 1);
}
function partnerOf(socket) {
  const u = users.get(socket.id);
  if (!u || !u.roomId) return null;
  const room = rooms.get(u.roomId);
  if (!room) return null;
  const partnerId = room.a === socket.id ? room.b : room.a;
  return { room, partnerId, partner: users.get(partnerId), me: u, side: room.a === socket.id ? 'a' : 'b' };
}
function endRoom(room, reason, exceptSocketId) {
  if (!rooms.has(room.id)) return;
  rooms.delete(room.id);
  for (const sid of [room.a, room.b]) {
    const u = users.get(sid);
    if (u && u.roomId === room.id) u.roomId = null;
    lastRoomBySocket.set(sid, { roomId: room.id, partnerVisitorId: sid === room.a ? room.bVid : room.aVid, endedAt: Date.now() });
    if (sid !== exceptSocketId) io.to(sid).emit('partnerLeft', { reason, roomId: room.id });
  }
}
function kickBannedVisitor(visitorId, ban) {
  for (const [sid, u] of users) {
    if (u.visitorId === visitorId || (ban.fpHash && u.fpHash === ban.fpHash)) {
      io.to(sid).emit('banned', { until: ban.until, reason: ban.reason, code: ban.id });
      const s = io.of('/').sockets.get(sid); if (s) s.disconnect(true);
    }
  }
}

// ---------------------------------------------------------------- sockets
io.on('connection', (socket) => {
  const ip = getIp(socket);
  const ua = socket.handshake.headers['user-agent'] || '';
  users.set(socket.id, {
    socketId: socket.id, visitorId: null, sessionId: null, country: 'XX', showCountry: true,
    interests: [], preferSameCountry: false, roomId: null, joinedAt: 0,
    ipHash: h16(BAN_SALT + 'ip:' + ip), fpHash: h16(BAN_SALT + 'fp:' + ip + '|' + ua),
    msgTimes: [], skipTimes: [], strikes: 0, lastTypingAt: 0,
  });

  socket.on('joinQueue', (data = {}) => {
    const u = users.get(socket.id);
    if (!u) return;
    u.visitorId = String(data.visitorId || '').slice(0, 80) || crypto.randomUUID();
    u.sessionId = String(data.sessionId || '').slice(0, 80);
    const cc = String(data.countryCode || '').toUpperCase();
    u.country = /^[A-Z]{2}$/.test(cc) ? cc : 'XX';
    // Cloudflare country (if behind CF) wins over client claim.
    const cf = String(socket.handshake.headers['cf-ipcountry'] || '').toUpperCase();
    if (/^[A-Z]{2}$/.test(cf)) u.country = cf;
    u.showCountry = data.showCountry !== false;
    u.preferSameCountry = !!data.preferSameCountry;
    u.interests = Array.isArray(data.interests) ? data.interests.map(s => String(s).slice(0, 30)).slice(0, 5) : [];

    const ban = activeBanFor(u);
    if (ban) {
      socket.emit('banned', { until: ban.until, reason: ban.reason, code: ban.id });
      return;
    }

    // Persist any blocks the client keeps locally (migration / cross-device convenience).
    if (Array.isArray(data.blockedIds)) {
      for (const to of data.blockedIds.slice(0, 100)) {
        const toId = String(to).slice(0, 80);
        if (toId && toId !== u.visitorId && !db.blocks.some(b => b.from === u.visitorId && b.to === toId)) {
          db.blocks.push({ from: u.visitorId, to: toId, at: Date.now() });
        }
      }
      saveDb();
    }

    if (u.roomId) return; // already in a chat
    removeFromQueue(socket.id); // avoid duplicates on re-join (skip flow)
    u.joinedAt = Date.now();
    queue.push(socket.id);
    socket.emit('queued', { position: queue.length });
    broadcastStats();
    tryMatch();
  });

  socket.on('cancelQueue', () => {
    removeFromQueue(socket.id);
    const u = users.get(socket.id); if (u) u.joinedAt = 0;
    socket.emit('queueCancelled');
    broadcastStats();
  });

  socket.on('sendMessage', (data = {}) => {
    const ctx = partnerOf(socket);
    if (!ctx || !ctx.partner) { socket.emit('systemError', { code: 'not_in_chat' }); return; }
    const u = ctx.me;
    const now = Date.now();
    // rate limit: max 10 messages / 10s
    u.msgTimes = u.msgTimes.filter(t => now - t < 10000);
    if (u.msgTimes.length >= 10) { socket.emit('systemError', { code: 'rate_limited' }); return; }
    u.msgTimes.push(now);

    let text = String(data.text || '').slice(0, 2000).trim();
    if (!text) return;

    // Minor-safety: block + auto-report + instant escalation handled by evaluateAutoBan.
    if (CRITICAL_MINOR_PATTERNS.some(re => re.test(text))) {
      u.strikes++;
      socket.emit('messageBlocked', { reason: 'minor_safety' });
      autoReportFromServer(ctx, 'minor_safety', '[blocked by safety filter]', u.strikes);
      return;
    }
    // Personal data protection for BOTH sides.
    if (hasPersonalData(text)) {
      socket.emit('messageBlocked', { reason: 'personal_data' });
      return;
    }
    // Spam links: max 2 links per person per chat.
    const links = text.match(LINK_RE) || [];
    if (links.length) {
      ctx.room.linkStrikes[ctx.side] += links.length;
      if (ctx.room.linkStrikes[ctx.side] > 2) { socket.emit('messageBlocked', { reason: 'spam_link' }); return; }
    }
    const { text: censored, hit } = censorProfanity(text);
    if (hit) u.strikes++;
    if (!ctx.room.wrote[ctx.side]) { ctx.room.wrote[ctx.side] = true; emitWrote(ctx.room); }
    io.to(ctx.partnerId).emit('message', { text: censored, ts: now, id: crypto.randomUUID() });
    socket.emit('messageAck', { id: crypto.randomUUID(), ts: now });
  });

  socket.on('typing', (data = {}) => {
    const ctx = partnerOf(socket); if (!ctx) return;
    const u = ctx.me, now = Date.now();
    if (data.isTyping && now - u.lastTypingAt < 800) return;
    if (data.isTyping) u.lastTypingAt = now;
    io.to(ctx.partnerId).emit('typing', { isTyping: !!data.isTyping });
  });

  socket.on('reaction', (data = {}) => {
    const ctx = partnerOf(socket); if (!ctx) return;
    const emoji = String(data.emoji || '').slice(0, 4);
    if (emoji) io.to(ctx.partnerId).emit('reaction', { emoji });
  });

  function leaveCurrent(reason) {
    const ctx = partnerOf(socket);
    if (!ctx) { // maybe skip while searching
      removeFromQueue(socket.id);
      return;
    }
    endRoom(ctx.room, reason, socket.id);
  }
  socket.on('skipChat', () => {
    const u = users.get(socket.id); if (!u) return;
    const now = Date.now();
    u.skipTimes = (u.skipTimes || []).filter(t => now - t < 60000);
    u.skipTimes.push(now);
    if (u.skipTimes.length > 30) { // skip-flooding / borderline bot behavior
      socket.emit('systemError', { code: 'skip_rate_limited' });
      return;
    }
    leaveCurrent('skipped');
    socket.emit('chatEnded', { reason: 'skipped' });
  });
  socket.on('endChat', () => {
    leaveCurrent('ended');
    socket.emit('chatEnded', { reason: 'ended' });
  });

  socket.on('blockUser', (data = {}) => {
    const ctx = partnerOf(socket);
    const targetVid = ctx ? (ctx.side === 'a' ? ctx.room.bVid : ctx.room.aVid)
      : (lastRoomBySocket.get(socket.id) || {}).partnerVisitorId;
    const u = users.get(socket.id);
    if (!u || !u.visitorId || !targetVid) return;
    if (!db.blocks.some(b => b.from === u.visitorId && b.to === targetVid)) {
      db.blocks.push({ from: u.visitorId, to: targetVid, at: Date.now() }); saveDb();
    }
    socket.emit('blockedOk', { visitorId: targetVid });
    if (ctx) { endRoom(ctx.room, 'blocked', socket.id); socket.emit('chatEnded', { reason: 'blocked' }); }
  });

  socket.on('getMyBlocks', () => {
    const u = users.get(socket.id);
    socket.emit('myBlocks', db.blocks.filter(b => b.from === (u && u.visitorId)).map(b => b.to));
  });
  socket.on('unblockUser', (data = {}) => {
    const u = users.get(socket.id);
    db.blocks = db.blocks.filter(b => !(b.from === (u && u.visitorId) && b.to === String(data.visitorId || '')));
    saveDb(); socket.emit('blockedOk', { unblocked: data.visitorId });
  });

  socket.on('reportUser', (data = {}) => {
    handleReport(socket, data, false);
  });

  // ---- Keep in touch (only once both have written, like the original)
  socket.on('keepTouchRequest', () => {
    const ctx = partnerOf(socket);
    if (!ctx || !(ctx.room.wrote.a && ctx.room.wrote.b)) return;
    io.to(ctx.partnerId).emit('keepTouchRequested');
  });
  socket.on('keepTouchAccept', () => {
    const ctx = partnerOf(socket);
    if (!ctx || !(ctx.room.wrote.a && ctx.room.wrote.b)) return;
    const aU = users.get(ctx.room.a), bU = users.get(ctx.room.b);
    io.to(ctx.room.a).emit('friendAdded', { partnerVisitorId: ctx.room.bVid, partnerCountry: bU ? bU.country : 'XX', partnerShowCountry: bU ? bU.showCountry : true });
    io.to(ctx.room.b).emit('friendAdded', { partnerVisitorId: ctx.room.aVid, partnerCountry: aU ? aU.country : 'XX', partnerShowCountry: aU ? aU.showCountry : true });
  });
  socket.on('keepTouchDecline', () => {
    const ctx = partnerOf(socket);
    if (!ctx) return;
    io.to(ctx.partnerId).emit('keepTouchDeclined');
  });

  // ------------------------------------------------------------ games
  socket.on('gameInvite', (data = {}) => {
    const ctx = partnerOf(socket); if (!ctx) return;
    const game = ['ttt', 'rps', 'guess'].includes(data.game) ? data.game : null;
    if (!game) return;
    io.to(ctx.partnerId).emit('gameInvite', { game, from: ctx.side });
  });
  socket.on('gameInviteResponse', (data = {}) => {
    const ctx = partnerOf(socket); if (!ctx) return;
    if (!data.accept) { io.to(ctx.partnerId).emit('gameDeclined', { game: data.game }); return; }
    const game = ['ttt', 'rps', 'guess'].includes(data.game) ? data.game : 'ttt';
    ctx.room.game = newGameState(game, ctx.room);
    broadcastGame(ctx.room);
  });
  socket.on('gameMove', (data = {}) => {
    const ctx = partnerOf(socket); if (!ctx || !ctx.room.game) return;
    applyGameMove(ctx, data);
  });
  socket.on('gameRematch', () => {
    const ctx = partnerOf(socket); if (!ctx || !ctx.room.game) return;
    ctx.room.game = newGameState(ctx.room.game.type, ctx.room);
    broadcastGame(ctx.room);
  });
  socket.on('gameClose', () => {
    const ctx = partnerOf(socket);
    if (ctx) { ctx.room.game = null; io.to(ctx.room.a).emit('gameClosed'); io.to(ctx.room.b).emit('gameClosed'); }
  });

  socket.on('disconnect', () => {
    removeFromQueue(socket.id);
    const u = users.get(socket.id);
    if (u && u.roomId) {
      const room = rooms.get(u.roomId);
      if (room) endRoom(room, 'disconnected', socket.id);
    }
    users.delete(socket.id);
    broadcastStats();
  });
});

function emitWrote(room) {
  io.to(room.a).emit('wroteState', { you: room.wrote.a, partner: room.wrote.b });
  io.to(room.b).emit('wroteState', { you: room.wrote.b, partner: room.wrote.a });
}
function broadcastStats() {
  io.emit('stats', { online: io.engine.clientsCount, queued: queue.length });
}
setInterval(broadcastStats, 15000);

// ------------------------------------------------------------ reporting (core improvement)
function autoReportFromServer(ctx, reason, note, strikes) {
  const report = {
    id: crypto.randomUUID(), reason, details: note,
    reporterVisitorId: 'system-filter', reportedVisitorId: ctx.side === 'a' ? ctx.room.bVid : ctx.room.aVid,
    reportedIpHash: ctx.me.ipHash, reportedFpHash: ctx.me.fpHash,
    reportedCountry: ctx.me.country, transcript: [], status: 'pending',
    source: 'auto-filter', strikes, createdAt: Date.now(),
  };
  db.reports.push(report);
  const ban = evaluateAutoBan(report);
  saveDb();
  if (ban) kickBannedVisitor(report.reportedVisitorId, ban);
}
function handleReport(socket, data, fromSystem) {
  const u = users.get(socket.id);
  if (!u || !u.visitorId) { socket.emit('systemError', { code: 'no_identity' }); return; }
  const reasonRaw = String(data.reason || 'other');
  const reason = REPORT_REASONS[reasonRaw] ? reasonRaw : 'other';

  // Resolve reported person from server-side room truth — never trust client-supplied IDs.
  let reportedVid = null, reportedUser = null, roomId = null, room = null, partnerSocketId = null;
  const ctx = partnerOf(socket);
  if (ctx) {
    room = ctx.room; roomId = room.id;
    partnerSocketId = ctx.partnerId; reportedUser = ctx.partner;
    reportedVid = ctx.side === 'a' ? room.bVid : room.aVid;
  } else {
    const last = lastRoomBySocket.get(socket.id);
    if (last && Date.now() - last.endedAt < 30 * 60e3) { reportedVid = last.partnerVisitorId; roomId = last.roomId; }
  }
  if (!reportedVid || reportedVid === u.visitorId) { socket.emit('systemError', { code: 'cannot_report' }); return; }
  if (!reportedUser) {
    for (const usr of users.values()) if (usr.visitorId === reportedVid) { reportedUser = usr; break; }
  }

  // One report per reporter per room.
  if (db.reports.some(r => r.reporterVisitorId === u.visitorId && r.reportedVisitorId === reportedVid && r.roomId === roomId)) {
    socket.emit('reportReceived', { alreadyReported: true });
    return;
  }

  const transcript = Array.isArray(data.transcript) ? data.transcript.slice(-50).map(m => ({
    from: m.from === 'partner' ? 'reported' : 'reporter',
    text: String(m.text || '').slice(0, 2000), ts: Number(m.ts) || Date.now(),
  })) : [];

  const report = {
    id: crypto.randomUUID(), reason, details: String(data.details || '').slice(0, 1000),
    reporterVisitorId: u.visitorId, reportedVisitorId: reportedVid,
    reportedIpHash: reportedUser ? reportedUser.ipHash : u.ipHash,
    reportedFpHash: reportedUser ? reportedUser.fpHash : u.fpHash,
    reportedCountry: reportedUser ? reportedUser.country : 'XX',
    reporterCountry: u.country, roomId, transcript,
    status: 'pending', source: 'user', createdAt: Date.now(),
  };
  db.reports.push(report);

  // Reporting also blocks the pair forever (unless the reporter explicitly unchecks — handled client-side by sending block:false)
  if (data.block !== false && !db.blocks.some(b => b.from === u.visitorId && b.to === reportedVid)) {
    db.blocks.push({ from: u.visitorId, to: reportedVid, at: Date.now() });
  }

  const ban = evaluateAutoBan(report);
  saveDb();

  socket.emit('reportReceived', {
    reportId: report.id, autoBanned: !!ban,
    action: ban ? 'banned' : (reason === 'minor_safety' ? 'banned' : 'queued_for_review'),
  });

  // End the chat for both; if auto-banned, also kick the reported socket.
  if (room) endRoom(room, 'reported', socket.id);
  socket.emit('chatEnded', { reason: 'reported' });
  if (ban && partnerSocketId) {
    io.to(partnerSocketId).emit('banned', { until: ban.until, reason: ban.reason, code: ban.id });
    const ps = io.of('/').sockets.get(partnerSocketId); if (ps) ps.disconnect(true);
  }
}

// ------------------------------------------------------------ games (server-authoritative-ish)
function newGameState(type, room) {
  if (type === 'ttt') return { type, board: Array(9).fill(null), turn: 'a', winner: null };
  if (type === 'rps') return { type, choices: {}, result: null };
  if (type === 'guess') return { type, secret: 1 + Math.floor(Math.random() * 100), turn: 'a', guesses: [], winner: null };
  return { type: 'ttt', board: Array(9).fill(null), turn: 'a', winner: null };
}
function broadcastGame(room) {
  if (!room.game) return;
  const safe = { ...room.game };
  if (safe.type === 'guess') delete safe.secret; // never reveal until won (winner guess reveals it)
  if (safe.type === 'rps' && !safe.result) safe.choices = {}; // keep choices secret until both in
  io.to(room.a).emit('gameState', { ...safe, youAre: 'a' });
  io.to(room.b).emit('gameState', { ...safe, youAre: 'b' });
}
function applyGameMove(ctx, data) {
  const g = ctx.room.game; const side = ctx.side;
  if (g.type === 'ttt') {
    if (g.winner || g.turn !== side) return;
    const i = Number(data.index);
    if (!Number.isInteger(i) || i < 0 || i > 8 || g.board[i]) return;
    g.board[i] = side;
    const lines = [[0,1,2],[3,4,5],[6,7,8],[0,3,6],[1,4,7],[2,5,8],[0,4,8],[2,4,6]];
    if (lines.some(L => L.every(c => g.board[c] === side))) g.winner = side;
    else if (g.board.every(Boolean)) g.winner = 'draw';
    else g.turn = side === 'a' ? 'b' : 'a';
  } else if (g.type === 'rps') {
    if (g.result) return;
    const choice = ['rock', 'paper', 'scissors'].includes(data.choice) ? data.choice : null;
    if (!choice) return;
    g.choices[side] = choice;
    if (g.choices.a && g.choices.b) {
      const beats = { rock: 'scissors', scissors: 'paper', paper: 'rock' };
      const a = g.choices.a, b = g.choices.b;
      g.result = a === b ? 'draw' : (beats[a] === b ? 'a' : 'b');
    }
  } else if (g.type === 'guess') {
    if (g.winner || g.turn !== side) return;
    const v = Number(data.value);
    if (!Number.isInteger(v) || v < 1 || v > 100) return;
    const hint = v === g.secret ? 'correct' : (v < g.secret ? 'higher' : 'lower');
    g.guesses.push({ by: side, value: v, hint });
    if (hint === 'correct') g.winner = side;
    else g.turn = side === 'a' ? 'b' : 'a';
  }
  broadcastGame(ctx.room);
}

server.listen(PORT, '0.0.0.0', () => {
  console.log(`StrangerChat listening on http://0.0.0.0:${PORT}`);
  console.log(`Admin: /admin (password: ${ADMIN_PASSWORD === 'admin123' ? 'admin123 ⚠️ CHANGE ME' : 'set via env'})`);
});
