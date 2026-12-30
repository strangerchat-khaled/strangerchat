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
// Owner (director) login comes ONLY from the environment — there is intentionally
// NO default admin password anywhere in the code, docs, or logs.
const OWNER_USERNAME = String(process.env.OWNER_USERNAME || 'owner').trim() || 'owner';
const OWNER_PASSWORD = process.env.OWNER_PASSWORD || process.env.ADMIN_PASSWORD || '';
const BAN_SALT = process.env.BAN_SALT || 'change-this-salt-in-production';
const EVIDENCE_KEY_RAW = process.env.EVIDENCE_ENCRYPTION_KEY || process.env.BAN_SALT || '';
const ALLOW_MOD_REGISTRATION = process.env.ALLOW_MOD_REGISTRATION === '1';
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
if (!Array.isArray(db.moderators)) db.moderators = []; // moderator accounts (passwords stored hashed)
if (!Array.isArray(db.adminAudit)) db.adminAudit = []; // admin action audit log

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

// ---------------------------------------------------------------- moderation evidence
// Captured server-side from the connection (never trusted from the client):
// IP, user-agent/device, and — when the site runs behind Cloudflare/a proxy that
// sends geo headers — city/region/ASN. Precise GPS is NEVER collected.
function cleanHeader(v, max = 160) {
  let out = String(v || '');
  try { out = decodeURIComponent(out); } catch (e) {}
  return out.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, max);
}
function httpIp(req) {
  const h = (req && req.headers) || {};
  const fwd = h['cf-connecting-ip'] || h['x-forwarded-for'] || '';
  if (fwd) return String(fwd).split(',')[0].trim();
  return (req && (req.ip || '')) || '';
}
function parseUserAgent(ua) {
  const str = String(ua || '');
  let browser = 'Unknown';
  if (/Edg\//.test(str)) browser = 'Edge';
  else if (/OPR\/|Opera/.test(str)) browser = 'Opera';
  else if (/Firefox\//.test(str)) browser = 'Firefox';
  else if (/Chrome\//.test(str)) browser = 'Chrome';
  else if (/Safari\//.test(str)) browser = 'Safari';
  let os = 'Unknown';
  if (/Windows NT/.test(str)) os = 'Windows';
  else if (/Android/.test(str)) os = 'Android';
  else if (/iPhone|iPad|iPod/.test(str)) os = 'iOS';
  else if (/Mac OS X|Macintosh/.test(str)) os = 'macOS';
  else if (/Linux/.test(str)) os = 'Linux';
  const deviceType = /iPad|Tablet/.test(str) ? 'Tablet' : /Android.*Mobile|Mobile|iPhone|iPod/.test(str) ? 'Mobile' : 'Desktop';
  let deviceModel = '';
  const m = str.match(/Android[^;]*;\s*([^;)]+?)(?:\s+Build\/|;|\))/i);
  if (m) deviceModel = m[1].trim().slice(0, 80);
  return { browser, os, deviceType, deviceModel };
}
function connectionEvidence(socket, ip, ipHash, fpHash) {
  const h = socket.handshake.headers || {};
  const ua = String(h['user-agent'] || '');
  const parsed = parseUserAgent(ua);
  const hdr = (...names) => {
    for (const n of names) { const v = cleanHeader(h[n]); if (v) return v; }
    return '';
  };
  return {
    ipAddress: ip || '', ipHash: ipHash || '', fpHash: fpHash || '',
    userAgent: ua.slice(0, 300),
    browser: parsed.browser, os: parsed.os, deviceType: parsed.deviceType, deviceModel: parsed.deviceModel,
    country: hdr('cf-ipcountry', 'x-vercel-ip-country').toUpperCase(),
    city: hdr('cf-city', 'x-vercel-ip-city'),
    region: hdr('cf-region', 'x-vercel-ip-region'),
    regionCode: hdr('cf-region-code'),
    postalCode: hdr('cf-postal-code'),
    timezoneHeader: hdr('cf-timezone'),
    asn: hdr('cf-asn', 'cf-ip-asn', 'x-vercel-ip-asn'),
    isp: hdr('cf-isp', 'cf-ip-organization', 'x-vercel-ip-isp'),
    capturedAt: Date.now(),
  };
}
function applyClientHints(u, data) {
  if (!u || !data) return;
  const hints = u.clientHints || (u.clientHints = {});
  const str = (v, max) => (typeof v === 'string' ? cleanHeader(v, max) : '');
  const tz = str(data.timezone, 60);
  if (tz && /^[A-Za-z0-9_\/+\-]+$/.test(tz)) hints.timezone = tz;
  const lang = str(data.language, 35);
  if (lang) hints.language = lang;
  const platform = str(data.platform, 60);
  if (platform) hints.platform = platform;
  const screen = str(data.screen, 30);
  if (/^\d{2,5}x\d{2,5}$/.test(screen)) hints.screen = screen;
  if (typeof data.touch === 'boolean') hints.touch = data.touch;
  const ct = str(data.connectionType, 20);
  if (ct) hints.connectionType = ct;
}
function snapshotEvidence(u, visitorId) {
  if (!u) return null;
  const ev = u.evidence || {};
  const hints = u.clientHints || {};
  return {
    visitorId: visitorId || u.visitorId || '',
    country: u.country || ev.country || 'XX',
    countrySource: ev.country ? 'connection-headers' : 'client-locale',
    showCountry: u.showCountry !== false,
    city: ev.city || '', region: ev.region || '', regionCode: ev.regionCode || '', postalCode: ev.postalCode || '',
    asn: ev.asn || '', isp: ev.isp || '',
    ipAddress: ev.ipAddress || '', ipHash: u.ipHash || ev.ipHash || '', fpHash: u.fpHash || ev.fpHash || '',
    userAgent: ev.userAgent || '', browser: ev.browser || '', os: ev.os || '',
    deviceType: ev.deviceType || '', deviceModel: ev.deviceModel || '',
    timezone: hints.timezone || ev.timezoneHeader || '', language: hints.language || '',
    platform: hints.platform || '', screen: hints.screen || '', touch: !!hints.touch,
    connectionType: hints.connectionType || '',
    capturedAt: Date.now(),
  };
}
function evidenceKey() {
  return crypto.createHash('sha256').update('evidence:' + (EVIDENCE_KEY_RAW || BAN_SALT)).digest();
}
function encryptText(txt) {
  if (!txt) return '';
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', evidenceKey(), iv);
  const enc = Buffer.concat([c.update(String(txt), 'utf8'), c.final()]);
  return [iv.toString('base64'), c.getAuthTag().toString('base64'), enc.toString('base64')].join('.');
}
function decryptText(payload) {
  try {
    const parts = String(payload || '').split('.');
    if (parts.length !== 3) return '';
    const d = crypto.createDecipheriv('aes-256-gcm', evidenceKey(), Buffer.from(parts[0], 'base64'));
    d.setAuthTag(Buffer.from(parts[1], 'base64'));
    return Buffer.concat([d.update(Buffer.from(parts[2], 'base64')), d.final()]).toString('utf8');
  } catch (e) { return ''; }
}
function encryptEvidence(ev) {
  if (!ev) return null;
  const out = { ...ev };
  out.ipAddressEnc = encryptText(ev.ipAddress || '');
  out.userAgentEnc = encryptText(ev.userAgent || '');
  delete out.ipAddress;
  delete out.userAgent;
  return out;
}
function decryptEvidence(stored) {
  if (!stored) return null;
  const out = { ...stored };
  out.ipAddress = decryptText(stored.ipAddressEnc || '');
  out.userAgent = decryptText(stored.userAgentEnc || '');
  delete out.ipAddressEnc;
  delete out.userAgentEnc;
  return out;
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
    evidence: report.reportedEvidence || null,
    reason, createdBy: 'auto', createdByRole: 'system', durationLabel: hours === null ? 'permanent' : (hours + 'h'), reportId: report.id,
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
app.use((req, res, next) => {
  const p = String(req.path || '').toLowerCase();
  if (p === '/admin.html' || p.startsWith('/admin/')) return res.status(404).send('Not found');
  next();
});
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
  const pool = db.letters.filter(l => l.text && l.authorVisitorId !== visitorId && !(l.seenBy || []).includes(visitorId));
  if (!pool.length) return null;
  const letter = pool[Math.floor(Math.random() * pool.length)];
  letter.seenBy = letter.seenBy || []; letter.seenBy.push(visitorId); saveDb();
  return letter;
}
const publicLetter = l => (l && l.text) ? ({ id: l.id, text: l.text, country: l.country, createdAt: l.createdAt, allowReply: l.allowReply !== false, hasReply: !!l.reply }) : null;
app.post('/api/letters', (req, res) => {
  const { visitorId, text, countryCode, allowReply } = req.body || {};
  let clean = String(text || '').slice(0, 1000).trim();
  if (!visitorId || !clean) return res.status(400).json({ error: 'empty' });
  if (hasPersonalData(clean)) return res.status(400).json({ error: 'personal_data' });
  clean = censorProfanity(clean).text;
  const cc = /^[A-Z]{2}$/.test(String(countryCode || '').toUpperCase()) ? String(countryCode).toUpperCase() : 'XX';
  const letter = { id: crypto.randomUUID(), authorVisitorId: String(visitorId).slice(0,80), text: clean, country: cc, createdAt: Date.now(), seenBy: [String(visitorId).slice(0,80)], allowReply: allowReply !== false, reply: null, keptBy: null };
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
  // Keeping a letter deletes its text from the service at once (a reply, if any, is kept for the writer).
  const l = db.letters.find(x => x.id === req.params.id);
  if (l) { l.text = ''; l.keptBy = String((req.body || {}).visitorId || '').slice(0,80); saveDb(); }
  res.json({ ok: true });
});
app.post('/api/letters/:id/reply', (req, res) => {
  const { visitorId, text, countryCode } = req.body || {};
  const l = db.letters.find(x => x.id === req.params.id);
  if (!l || !l.text) return res.status(404).json({ error: 'not_found' });
  if (l.allowReply === false) return res.status(403).json({ error: 'replies_off' });
  if (l.reply) return res.status(409).json({ error: 'already_replied' });
  if (String(visitorId || '') === l.authorVisitorId) return res.status(403).json({ error: 'own_letter' });
  let clean = String(text || '').slice(0, 1000).trim();
  if (!clean || !visitorId) return res.status(400).json({ error: 'empty' });
  if (hasPersonalData(clean)) return res.status(400).json({ error: 'personal_data' });
  clean = censorProfanity(clean).text;
  const cc = /^[A-Z]{2}$/.test(String(countryCode || '').toUpperCase()) ? String(countryCode).toUpperCase() : 'XX';
  l.reply = { visitorId: String(visitorId).slice(0,80), country: cc, text: clean, ts: Date.now() };
  saveDb(); res.json({ ok: true });
});
app.get('/api/letters/mine', (req, res) => {
  pruneLetters();
  const vid = String(req.query.visitorId || '');
  const mine = db.letters.filter(l => l.authorVisitorId === vid && (l.text || l.reply))
    .sort((a, b) => b.createdAt - a.createdAt).slice(0, 20)
    .map(l => ({ id: l.id, text: l.text, country: l.country, createdAt: l.createdAt, kept: !!l.keptBy, reply: l.reply }));
  res.json({ letters: mine });
});
app.post('/api/letters/:id/delete', (req, res) => {
  const vid = String((req.body || {}).visitorId || '');
  db.letters = db.letters.filter(x => !(x.id === req.params.id && x.authorVisitorId === vid));
  saveDb(); res.json({ ok: true });
});

app.get('/api/stats', (req, res) => {
  rollDay();
  res.json({ online: io.engine.clientsCount, queued: queue.length, chatsToday: db.counters.chatsToday });
});

// ---- admin API (owner + moderator accounts with per-account permissions)
// Entry page: /admin only (the static /admin.html path is blocked above).
// The owner (director) account comes from OWNER_USERNAME/OWNER_PASSWORD env vars —
// there is NO default password. Moderator accounts are created by the owner in the
// dashboard (or via self-registration + owner approval when ALLOW_MOD_REGISTRATION=1).
const MOD_PERMS = ['viewReports', 'reviewReports', 'banTemporary', 'banPermanent', 'unban', 'viewEvidence'];
const adminSessions = new Map(); // sha(token) -> { actorId, expiresAt }
const loginAttempts = new Map(); // key -> { count, until }
const USERNAME_RE = /^[a-z0-9_.-]{3,40}$/;

function normalizeUsername(u) { return String(u || '').trim().toLowerCase().slice(0, 40); }
function sanitizePermissions(input) {
  const out = {};
  for (const p of MOD_PERMS) out[p] = !!(input && input[p]);
  return out;
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return { salt, hash };
}
function verifyPassword(password, salt, hash) {
  try {
    const h = crypto.scryptSync(String(password || ''), String(salt || ''), 64);
    const expected = Buffer.from(String(hash || ''), 'hex');
    return expected.length === h.length && crypto.timingSafeEqual(h, expected);
  } catch (e) { return false; }
}
function verifyOwnerPassword(password) {
  if (!OWNER_PASSWORD) return false;
  const a = crypto.createHash('sha256').update(String(password || '')).digest();
  const b = crypto.createHash('sha256').update(OWNER_PASSWORD).digest();
  return crypto.timingSafeEqual(a, b);
}
function ownerActor() {
  const perms = {};
  for (const p of MOD_PERMS) perms[p] = true;
  return { id: 'owner', username: OWNER_USERNAME, displayName: 'المدير', role: 'owner', isOwner: true, permissions: perms };
}
function actorFromModerator(m) {
  return {
    id: m.id, username: m.username, displayName: m.displayName || m.username,
    role: m.role || 'moderator', isOwner: false,
    permissions: sanitizePermissions(m.permissions),
  };
}
function publicActor(a) {
  if (!a) return null;
  return { id: a.id, username: a.username, displayName: a.displayName, role: a.role, isOwner: !!a.isOwner, permissions: a.permissions };
}
function publicModerator(m) {
  return {
    id: m.id, username: m.username, displayName: m.displayName || m.username,
    role: m.role || 'moderator', permissions: sanitizePermissions(m.permissions),
    approved: !!m.approved, active: !!m.active,
    createdAt: m.createdAt || null, createdBy: m.createdBy || 'owner', lastLoginAt: m.lastLoginAt || null,
  };
}
function parseCookieToken(req) {
  const cookie = String((req.headers && req.headers.cookie) || '');
  for (const part of cookie.split(';')) {
    const kv = part.trim().split('=');
    if (kv[0] === 'sc_admin_session') return decodeURIComponent(kv.slice(1).join('=') || '');
  }
  return '';
}
function resolveAdmin(req) {
  const token = parseCookieToken(req) || (req.headers.authorization || '').replace(/^Bearer\s+/i, '') || (req.headers['x-admin-token'] || '');
  if (!token) return null;
  const key = sha(String(token));
  const sess = adminSessions.get(key);
  if (!sess) return null;
  if (sess.expiresAt < Date.now()) { adminSessions.delete(key); return null; }
  if (sess.actorId === 'owner') return ownerActor();
  const m = db.moderators.find(x => x.id === sess.actorId);
  if (!m || !m.approved || !m.active) return null;
  return actorFromModerator(m);
}
function adminAuth(req, res, next) {
  req.admin = resolveAdmin(req);
  if (req.admin) return next();
  return res.status(401).json({ error: 'unauthorized' });
}
function csrfGuard(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (req.get('x-sc-admin') === '1') return next();
  return res.status(403).json({ error: 'csrf_header_required' });
}
function requirePerm(perm) {
  return (req, res, next) => {
    if (!req.admin) return res.status(401).json({ error: 'unauthorized' });
    if (req.admin.isOwner || (req.admin.permissions && req.admin.permissions[perm])) return next();
    return res.status(403).json({ error: 'forbidden', need: perm });
  };
}
function requireAnyPerm(perms) {
  return (req, res, next) => {
    if (!req.admin) return res.status(401).json({ error: 'unauthorized' });
    if (req.admin.isOwner || perms.some(p => req.admin.permissions && req.admin.permissions[p])) return next();
    return res.status(403).json({ error: 'forbidden', need: perms });
  };
}
function requireOwner(req, res, next) {
  if (!req.admin) return res.status(401).json({ error: 'unauthorized' });
  if (!req.admin.isOwner) return res.status(403).json({ error: 'owner_only' });
  return next();
}
function audit(actor, action, targetType, targetId, details) {
  try {
    db.adminAudit.push({
      id: crypto.randomUUID(),
      actor: actor ? actor.username : 'system', actorRole: actor ? actor.role : 'system',
      action, targetType: targetType || '', targetId: String(targetId || ''),
      details: String(details || '').slice(0, 500), at: Date.now(),
    });
    db.adminAudit = db.adminAudit.slice(-800);
    saveDb();
  } catch (e) {}
}
function loginRateLimited(key) {
  const now = Date.now();
  const rec = loginAttempts.get(key);
  if (rec && rec.until > now && rec.count >= 10) return true;
  if (!rec || rec.until <= now) loginAttempts.set(key, { count: 1, until: now + 15 * 60e3 });
  else rec.count++;
  return false;
}
function publicEvidence(stored, actor) {
  if (!stored) return null;
  const ev = decryptEvidence(stored);
  const canView = !!(actor && (actor.isOwner || (actor.permissions && actor.permissions.viewEvidence)));
  if (canView) return ev;
  return {
    visitorId: ev.visitorId || '', country: ev.country || 'XX', countrySource: ev.countrySource || '',
    browser: ev.browser || '', os: ev.os || '', deviceType: ev.deviceType || '',
    timezone: ev.timezone || '', language: ev.language || '', capturedAt: ev.capturedAt || null,
    city: 'مخفي — يتطلب صلاحية viewEvidence', region: 'مخفي', regionCode: 'مخفي', postalCode: 'مخفي',
    asn: 'مخفي', isp: 'مخفي', ipAddress: 'مخفي', userAgent: 'مخفي',
  };
}
function publicReport(r, actor) {
  const { reportedEvidence, reporterEvidence, ...rest } = r;
  return {
    ...rest,
    evidence: publicEvidence(reportedEvidence, actor),
    reporterEvidence: publicEvidence(reporterEvidence, actor),
  };
}
function publicBan(b, actor) {
  if (!b) return null;
  const { evidence, ...rest } = b;
  return { ...rest, evidence: publicEvidence(evidence, actor) };
}
function parseBanDuration(body) {
  const d = String((body && body.duration) || '').trim();
  const map = { '1h': 3600e3, '24h': 24 * 3600e3, '7d': 7 * 24 * 3600e3, '30d': 30 * 24 * 3600e3, '90d': 90 * 24 * 3600e3, permanent: null };
  if (Object.prototype.hasOwnProperty.call(map, d)) {
    return { until: map[d] === null ? null : Date.now() + map[d], permanent: map[d] === null, label: d };
  }
  if (body && body.durationHours === 'permanent') return { until: null, permanent: true, label: 'permanent' };
  if (body && Object.prototype.hasOwnProperty.call(body, 'durationHours') && body.durationHours === null) {
    return { until: null, permanent: true, label: 'permanent' };
  }
  const h = Number(body && body.durationHours);
  if (Number.isFinite(h) && h > 0) return { until: Date.now() + h * 3600e3, permanent: false, label: h + 'h' };
  return null;
}
function canBanDuration(actor, permanent) {
  if (!actor) return false;
  if (actor.isOwner) return true;
  return permanent ? !!actor.permissions.banPermanent : !!actor.permissions.banTemporary;
}
function setSessionCookie(req, res, token) {
  const secure = req.secure || String(req.headers['x-forwarded-proto'] || '').includes('https');
  res.setHeader('Set-Cookie',
    'sc_admin_session=' + encodeURIComponent(token) + '; HttpOnly; Path=/; SameSite=Lax; Max-Age=43200' + (secure ? '; Secure' : ''));
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'sc_admin_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0');
}
function startAdminSession(req, res, actor) {
  const token = crypto.randomBytes(32).toString('hex');
  adminSessions.set(sha(token), { actorId: actor.id, expiresAt: Date.now() + 12 * 3600e3 });
  setSessionCookie(req, res, token);
  return token;
}

app.get('/api/admin/config', (req, res) => {
  res.json({ registrationOpen: ALLOW_MOD_REGISTRATION, ownerConfigured: !!OWNER_PASSWORD });
});
app.post('/api/admin/login', (req, res) => {
  const username = normalizeUsername((req.body || {}).username);
  const password = String((req.body || {}).password || '');
  const rateKey = 'login:' + httpIp(req) + '|' + username;
  if (loginRateLimited(rateKey)) return res.status(429).json({ error: 'too_many_attempts' });
  let actor = null;
  if (username && username === normalizeUsername(OWNER_USERNAME)) {
    if (!OWNER_PASSWORD) {
      return res.status(503).json({ error: 'owner_not_configured', message: 'Set OWNER_USERNAME and OWNER_PASSWORD in the environment to enable the owner login.' });
    }
    if (verifyOwnerPassword(password)) actor = ownerActor();
  } else if (username) {
    const m = db.moderators.find(x => normalizeUsername(x.username) === username);
    if (m && m.approved && m.active && verifyPassword(password, m.passwordSalt, m.passwordHash)) {
      m.lastLoginAt = Date.now(); saveDb();
      actor = actorFromModerator(m);
    }
  }
  if (!actor) return res.status(401).json({ error: 'wrong_credentials' });
  loginAttempts.delete(rateKey);
  const token = startAdminSession(req, res, actor);
  audit(actor, 'login', 'session', actor.id, '');
  res.json({ token, user: publicActor(actor) });
});
app.post('/api/admin/logout', adminAuth, csrfGuard, (req, res) => {
  const token = parseCookieToken(req) || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (token) adminSessions.delete(sha(String(token)));
  clearSessionCookie(res);
  res.json({ ok: true });
});
app.get('/api/admin/me', adminAuth, (req, res) => res.json({ user: publicActor(req.admin) }));
app.post('/api/admin/register', (req, res) => {
  if (!ALLOW_MOD_REGISTRATION) return res.status(403).json({ error: 'registration_closed' });
  const username = normalizeUsername((req.body || {}).username);
  const password = String((req.body || {}).password || '');
  const displayName = String((req.body || {}).displayName || username).trim().slice(0, 60);
  if (!USERNAME_RE.test(username)) return res.status(400).json({ error: 'invalid_username' });
  if (password.length < 10) return res.status(400).json({ error: 'password_too_short' });
  if (username === normalizeUsername(OWNER_USERNAME)) return res.status(409).json({ error: 'username_taken' });
  if (db.moderators.some(m => normalizeUsername(m.username) === username)) return res.status(409).json({ error: 'username_taken' });
  if (loginRateLimited('register:' + httpIp(req))) return res.status(429).json({ error: 'too_many_attempts' });
  const { salt, hash } = hashPassword(password);
  const mod = {
    id: crypto.randomUUID(), username, displayName, role: 'moderator',
    passwordSalt: salt, passwordHash: hash,
    permissions: sanitizePermissions(null),
    approved: false, active: false,
    createdAt: Date.now(), createdBy: 'self-registration', lastLoginAt: null,
  };
  db.moderators.push(mod); saveDb();
  audit({ username: 'self-register', role: 'pending' }, 'moderator_register', 'moderator', mod.id, username);
  res.json({ ok: true, pending: true });
});

// ---- moderator account management (owner/director only)
app.get('/api/admin/moderators', adminAuth, requireOwner, (req, res) => {
  res.json({ owner: publicActor(ownerActor()), moderators: db.moderators.map(publicModerator) });
});
app.post('/api/admin/moderators', adminAuth, csrfGuard, requireOwner, (req, res) => {
  const body = req.body || {};
  const username = normalizeUsername(body.username);
  const password = String(body.password || '');
  if (!USERNAME_RE.test(username)) return res.status(400).json({ error: 'invalid_username' });
  if (password.length < 10) return res.status(400).json({ error: 'password_too_short' });
  if (username === normalizeUsername(OWNER_USERNAME)) return res.status(409).json({ error: 'username_taken' });
  if (db.moderators.some(m => normalizeUsername(m.username) === username)) return res.status(409).json({ error: 'username_taken' });
  const { salt, hash } = hashPassword(password);
  const mod = {
    id: crypto.randomUUID(), username,
    displayName: String(body.displayName || username).trim().slice(0, 60) || username,
    role: body.role === 'senior' ? 'senior' : 'moderator',
    passwordSalt: salt, passwordHash: hash,
    permissions: sanitizePermissions(body.permissions),
    approved: body.approved === false ? false : true,
    active: body.active === false ? false : true,
    createdAt: Date.now(), createdBy: req.admin.username, lastLoginAt: null,
  };
  db.moderators.push(mod); saveDb();
  audit(req.admin, 'moderator_create', 'moderator', mod.id, username);
  res.json({ moderator: publicModerator(mod) });
});
app.patch('/api/admin/moderators/:id', adminAuth, csrfGuard, requireOwner, (req, res) => {
  const m = db.moderators.find(x => x.id === req.params.id);
  if (!m) return res.status(404).json({ error: 'not_found' });
  const body = req.body || {};
  if (body.displayName !== undefined) m.displayName = String(body.displayName).trim().slice(0, 60) || m.username;
  if (body.role === 'senior' || body.role === 'moderator') m.role = body.role;
  if (body.permissions !== undefined) m.permissions = sanitizePermissions(body.permissions);
  if (body.active !== undefined) m.active = !!body.active;
  if (body.approved !== undefined) m.approved = !!body.approved;
  if (body.password) {
    const pw = String(body.password);
    if (pw.length < 10) return res.status(400).json({ error: 'password_too_short' });
    const { salt, hash } = hashPassword(pw);
    m.passwordSalt = salt; m.passwordHash = hash;
  }
  saveDb();
  audit(req.admin, 'moderator_update', 'moderator', m.id, m.username);
  res.json({ moderator: publicModerator(m) });
});
app.post('/api/admin/moderators/:id/approve', adminAuth, csrfGuard, requireOwner, (req, res) => {
  const m = db.moderators.find(x => x.id === req.params.id);
  if (!m) return res.status(404).json({ error: 'not_found' });
  m.approved = (req.body || {}).approved === false ? false : true;
  if (m.approved && (req.body || {}).active !== false) m.active = true;
  if ((req.body || {}).permissions) m.permissions = sanitizePermissions((req.body || {}).permissions);
  saveDb();
  audit(req.admin, 'moderator_approve', 'moderator', m.id, m.username);
  res.json({ moderator: publicModerator(m) });
});
app.delete('/api/admin/moderators/:id', adminAuth, csrfGuard, requireOwner, (req, res) => {
  const before = db.moderators.length;
  db.moderators = db.moderators.filter(x => x.id !== req.params.id);
  if (db.moderators.length === before) return res.status(404).json({ error: 'not_found' });
  for (const [k, v] of [...adminSessions.entries()]) if (v.actorId === req.params.id) adminSessions.delete(k);
  saveDb();
  audit(req.admin, 'moderator_delete', 'moderator', req.params.id, '');
  res.json({ ok: true });
});

// ---- reports: moderators review the evidence BEFORE any manual ban
app.get('/api/admin/overview', adminAuth, requirePerm('viewReports'), (req, res) => {
  rollDay();
  const now = Date.now();
  res.json({
    online: io.engine.clientsCount, queued: queue.length,
    activeChats: rooms.size, chatsToday: db.counters.chatsToday,
    reportsPending: db.reports.filter(r => r.status === 'pending').length,
    reportsToday: db.reports.filter(r => r.createdAt > now - 24 * 3600e3).length,
    bansActive: db.bans.filter(b => !b.until || b.until > now).length,
    moderatorsActive: db.moderators.filter(m => m.approved && m.active).length,
    moderatorsPending: db.moderators.filter(m => !m.approved).length,
  });
});
app.get('/api/admin/reports', adminAuth, requirePerm('viewReports'), (req, res) => {
  let list = [...db.reports].sort((a, b) => b.createdAt - a.createdAt);
  if (req.query.status) list = list.filter(r => r.status === req.query.status);
  res.json(list.slice(0, 200).map(r => publicReport(r, req.admin)));
});
app.get('/api/admin/reports/:id', adminAuth, requirePerm('viewReports'), (req, res) => {
  const r = db.reports.find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: 'not_found' });
  res.json(publicReport(r, req.admin));
});
app.patch('/api/admin/reports/:id', adminAuth, csrfGuard, requirePerm('viewReports'), requirePerm('reviewReports'), (req, res) => {
  const r = db.reports.find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: 'not_found' });
  const body = req.body || {};
  if (['pending', 'reviewed', 'actioned', 'dismissed'].includes(body.status)) r.status = body.status;
  if (body.adminNote !== undefined) r.adminNote = String(body.adminNote || '').slice(0, 500);
  r.reviewedBy = req.admin.username;
  r.reviewedAt = Date.now();
  saveDb();
  audit(req.admin, 'report_status', 'report', r.id, r.status);
  res.json(publicReport(r, req.admin));
});
app.post('/api/admin/reports/:id/ban', adminAuth, csrfGuard, requirePerm('viewReports'), (req, res) => {
  const r = db.reports.find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: 'not_found' });
  const body = req.body || {};
  const dur = parseBanDuration(body);
  if (!dur) return res.status(400).json({ error: 'invalid_duration' });
  if (!canBanDuration(req.admin, dur.permanent)) {
    return res.status(403).json({ error: 'forbidden', need: dur.permanent ? 'banPermanent' : 'banTemporary' });
  }
  const ban = createBanRecord({
    visitorId: r.reportedVisitorId,
    ipHash: r.reportedIpHash || '', fpHash: r.reportedFpHash || '',
    evidence: r.reportedEvidence || null,
    reason: String(body.reason || ('manual:' + r.reason)).slice(0, 200),
    createdBy: req.admin.username, createdByRole: req.admin.role, reportId: r.id,
    until: dur.until, durationLabel: dur.label,
  });
  r.status = 'actioned';
  r.reviewedBy = req.admin.username;
  r.reviewedAt = Date.now();
  r.banId = ban.id;
  saveDb();
  audit(req.admin, 'ban_create', 'report', r.id, dur.label + ' visitor ' + String(r.reportedVisitorId).slice(0, 8));
  kickBannedVisitor(r.reportedVisitorId, ban);
  res.json({ ban: publicBan(ban, req.admin), report: publicReport(r, req.admin) });
});

// ---- bans
app.get('/api/admin/bans', adminAuth, requireAnyPerm(['viewReports', 'banTemporary', 'banPermanent', 'unban']), (req, res) => {
  res.json([...db.bans].sort((a, b) => b.createdAt - a.createdAt).map(b => publicBan(b, req.admin)));
});
app.post('/api/admin/bans', adminAuth, csrfGuard, (req, res) => {
  const body = req.body || {};
  const dur = parseBanDuration(body);
  if (!dur) return res.status(400).json({ error: 'invalid_duration' });
  if (!canBanDuration(req.admin, dur.permanent)) {
    return res.status(403).json({ error: 'forbidden', need: dur.permanent ? 'banPermanent' : 'banTemporary' });
  }
  let vid = body.visitorId ? String(body.visitorId).slice(0, 80) : null;
  let evidence = null, ipHash = '', fpHash = '', reportId = body.reportId || null;
  if (reportId) {
    const r = db.reports.find(x => x.id === reportId);
    if (!r) return res.status(404).json({ error: 'report_not_found' });
    vid = r.reportedVisitorId; ipHash = r.reportedIpHash || ''; fpHash = r.reportedFpHash || '';
    evidence = r.reportedEvidence || null;
  }
  if (!vid) return res.status(400).json({ error: 'visitorId or reportId required' });
  if (!evidence) {
    let online = null;
    for (const u of users.values()) if (u.visitorId === vid) { online = u; break; }
    if (online) {
      evidence = encryptEvidence(snapshotEvidence(online, vid));
      ipHash = ipHash || online.ipHash || ''; fpHash = fpHash || online.fpHash || '';
    }
  }
  const ban = createBanRecord({
    visitorId: vid, ipHash, fpHash, evidence,
    reason: String(body.reason || 'manual').slice(0, 200),
    createdBy: req.admin.username, createdByRole: req.admin.role, reportId: reportId || null,
    until: dur.until, durationLabel: dur.label,
  });
  if (reportId) {
    const r = db.reports.find(x => x.id === reportId);
    if (r) { r.status = 'actioned'; r.reviewedBy = req.admin.username; r.reviewedAt = Date.now(); r.banId = ban.id; }
  }
  saveDb();
  audit(req.admin, 'ban_create', 'ban', ban.id, dur.label + ' visitor ' + String(vid).slice(0, 8));
  kickBannedVisitor(vid, ban);
  res.json(publicBan(ban, req.admin));
});
app.delete('/api/admin/bans/:id', adminAuth, csrfGuard, requirePerm('unban'), (req, res) => {
  const target = db.bans.find(b => b.id === req.params.id);
  db.bans = db.bans.filter(b => b.id !== req.params.id);
  saveDb();
  audit(req.admin, 'ban_remove', 'ban', req.params.id, target ? String(target.visitorId).slice(0, 8) : '');
  res.json({ ok: true });
});
app.get('/api/admin/audit', adminAuth, requireOwner, (req, res) => {
  res.json([...db.adminAudit].sort((a, b) => b.at - a.at).slice(0, 100));
});
function createBanRecord(fields) {
  const ban = {
    id: crypto.randomUUID(),
    visitorId: fields.visitorId,
    ipHash: fields.ipHash || '', fpHash: fields.fpHash || '',
    evidence: fields.evidence || null,
    reason: fields.reason || 'manual',
    createdBy: fields.createdBy || 'admin', createdByRole: fields.createdByRole || 'admin',
    reportId: fields.reportId || null,
    durationLabel: fields.durationLabel || '',
    createdAt: Date.now(), until: fields.until === undefined ? null : fields.until,
  };
  db.bans.push(ban);
  saveDb();
  return ban;
}
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));


// ---------------------------------------------------------------- regions (Who to meet)
const REGION_SETS = {
  mena: ['EG','SA','AE','QA','KW','BH','OM','JO','LB','IQ','SY','YE','PS','MA','DZ','TN','LY','SD','IL'],
  africa: ['NG','KE','ZA','GH','TZ','UG','ET','SN','CI','AO','CM','MZ','MG','ZW','ZM','ML','NE','TD','SO','ER','BJ','BF','BW','CD','CG','GM','GN','GW','LR','MW','MR','MU','NA','RW','SC','SL','ST','TG','SS'],
  europe: ['GB','FR','DE','ES','IT','PT','NL','BE','CH','AT','SE','NO','DK','FI','IE','PL','CZ','HU','GR','RO','BG','HR','RS','SK','SI','LT','LV','EE','IS','LU','MT','CY','UA','BY','MD','ME','MK','AL','BA','AD','LI','MC','SM','VA'],
  asia: ['IN','PK','BD','LK','NP','JP','KR','CN','TW','HK','SG','MY','TH','VN','PH','ID','KH','MM','LA','BN','TR','RU','AF','IR','KZ','UZ','TJ','KG','TM','AZ','GE','AM','BT','MV','MN','KP'],
  namerica: ['US','CA','MX','GT','CU','DO','HT','JM','BS','BZ','CR','PA','SV','HN','NI','TT','BB','GY'],
  samerica: ['BR','AR','CL','CO','PE','VE','EC','UY','PY','BO','SR','GF'],
  oceania: ['AU','NZ','FJ','PG','SB','VU','NC','PF','WS','TO','KI','FM','MH','PW','NR','TV'],
};
function regionOf(code) {
  for (const [r, list] of Object.entries(REGION_SETS)) if (list.includes(code)) return r;
  return null;
}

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
    // Pass 1: honor same-country-first. Pass 2: same region (if requested). Pass 3: anyone.
    for (const pass of [1, 2, 3]) {
      for (let i = 0; i < waiting.length; i++) {
        for (let j = i + 1; j < waiting.length; j++) {
          const a = waiting[i], b = waiting[j];
          if (!canPair(a, b)) continue;
          if (pass === 1) {
            const wantsSame = a.preferSameCountry || b.preferSameCountry;
            if (wantsSame && !(a.country !== 'XX' && a.country === b.country)) continue;
          }
          if (pass === 2) {
            const aReg = regionOf(a.country), bReg = regionOf(b.country);
            const wantsRegion = r => r && r !== 'anywhere';
            if ((wantsRegion(a.regionPref) || wantsRegion(b.regionPref)) && !(aReg && aReg === bReg)) continue;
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
  const room = { id: roomId, a: a.socketId, b: b.socketId, aVid: a.visitorId, bVid: b.visitorId, createdAt: Date.now(), game: null, linkStrikes: { a: 0, b: 0 }, wrote: { a: false, b: false }, connected: { a: true, b: true }, graceTimers: { a: null, b: null }, evidence: { a: snapshotEvidence(a), b: snapshotEvidence(b) } };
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
      partnerVisitorId: partner.visitorId,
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
  if (room.graceTimers) { clearTimeout(room.graceTimers.a); clearTimeout(room.graceTimers.b); }
  for (const sid of [room.a, room.b]) {
    const u = users.get(sid);
    if (u && u.roomId === room.id) u.roomId = null;
    const selfSide = sid === room.a ? 'a' : 'b';
    const partnerSide = selfSide === 'a' ? 'b' : 'a';
    lastRoomBySocket.set(sid, {
      roomId: room.id, partnerVisitorId: sid === room.a ? room.bVid : room.aVid, endedAt: Date.now(),
      evidencePartner: room.evidence ? room.evidence[partnerSide] : null,
      evidenceSelf: room.evidence ? room.evidence[selfSide] : null,
    });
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
  const ipHash0 = h16(BAN_SALT + 'ip:' + ip), fpHash0 = h16(BAN_SALT + 'fp:' + ip + '|' + ua);
  users.set(socket.id, {
    socketId: socket.id, visitorId: null, sessionId: null, country: 'XX', showCountry: true,
    interests: [], preferSameCountry: false, roomId: null, joinedAt: 0,
    ipHash: ipHash0, fpHash: fpHash0,
    evidence: connectionEvidence(socket, ip, ipHash0, fpHash0), clientHints: {},
    msgTimes: [], skipTimes: [], strikes: 0, lastTypingAt: 0,
  });

  socket.on('identify', (data = {}) => {
    const u = users.get(socket.id);
    if (!u) return;
    if (data.visitorId) u.visitorId = String(data.visitorId).slice(0, 80);
    if (data.sessionId) u.sessionId = String(data.sessionId).slice(0, 80);
    const cc = String(data.countryCode || '').toUpperCase();
    if (/^[A-Z]{2}$/.test(cc)) u.country = cc;
    const cf = String(socket.handshake.headers['cf-ipcountry'] || '').toUpperCase();
    if (/^[A-Z]{2}$/.test(cf)) u.country = cf;
    if (data.showCountry !== undefined) u.showCountry = data.showCountry !== false;
    if (data.preferSameCountry !== undefined) u.preferSameCountry = !!data.preferSameCountry;
    if (data.regionPref) u.regionPref = data.regionPref;
    if (Array.isArray(data.interests)) u.interests = data.interests.map(x => String(x).slice(0, 30)).slice(0, 5);
    applyClientHints(u, data);
    const ban = activeBanFor(u);
    if (ban) socket.emit('banned', { until: ban.until, reason: ban.reason, code: ban.id });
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
    u.regionPref = ['mena','africa','europe','asia','namerica','samerica','oceania'].includes(data.regionPref) ? data.regionPref : 'anywhere';
    u.interests = Array.isArray(data.interests) ? data.interests.map(s => String(s).slice(0, 30)).slice(0, 5) : [];
    applyClientHints(u, data);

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

  socket.on('getMyBlocks', (data = {}) => {
    const u = users.get(socket.id);
    if (u && !u.visitorId && data.visitorId) u.visitorId = String(data.visitorId).slice(0, 80);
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

  // ---- friends: presence + chat invites
  socket.on('friendStatus', (data = {}) => {
    const ids = Array.isArray(data.ids) ? data.ids.slice(0, 50).map(x => String(x).slice(0, 80)) : [];
    const result = ids.map(id => {
      let found = null;
      for (const u of users.values()) if (u.visitorId === id && !u.disconnected) { found = u; break; }
      return { id, online: !!found, searching: found ? queue.includes(found.socketId) : false, inChat: found ? !!found.roomId : false };
    });
    socket.emit('friendStatusResult', result);
  });
  socket.on('requestFriendChat', (data = {}) => {
    const me = users.get(socket.id);
    if (me && !me.visitorId && data.fromVisitorId) me.visitorId = String(data.fromVisitorId).slice(0, 80);
    const targetId = String(data.visitorId || '');
    if (!me || !me.visitorId || !targetId || targetId === me.visitorId) return;
    if (me.roomId) { socket.emit('friendChatResult', { ok: false, reason: 'busy_self' }); return; }
    let target = null;
    for (const u of users.values()) if (u.visitorId === targetId && !u.disconnected) { target = u; break; }
    if (!target) { socket.emit('friendChatResult', { ok: false, reason: 'offline' }); return; }
    if (target.roomId) { socket.emit('friendChatResult', { ok: false, reason: 'busy' }); return; }
    io.to(target.socketId).emit('friendChatRequest', {
      fromVisitorId: me.visitorId,
      fromCountry: me.showCountry ? me.country : 'XX',
    });
    socket.emit('friendChatRequested', { toVisitorId: targetId });
  });
  socket.on('friendChatAccept', (data = {}) => {
    const me = users.get(socket.id);
    if (me && !me.visitorId && data.visitorId) me.visitorId = String(data.visitorId).slice(0, 80);
    const fromId = String(data.fromVisitorId || '');
    if (!me || !me.visitorId || me.roomId) return;
    let other = null;
    for (const u of users.values()) if (u.visitorId === fromId && !u.disconnected) { other = u; break; }
    if (!other || other.roomId) return;
    removeFromQueue(me.socketId); removeFromQueue(other.socketId);
    createRoom(other, me);
  });
  socket.on('friendChatDecline', (data = {}) => {
    const fromId = String(data.fromVisitorId || '');
    for (const u of users.values()) if (u.visitorId === fromId) io.to(u.socketId).emit('friendChatDeclined');
  });

  // ---- resume after a dropped connection (30s grace, like the original's reconnecting state)
  socket.on('resumeChat', (data = {}) => {
    const room = rooms.get(String(data.roomId || ''));
    const vid = String(data.visitorId || '');
    if (!room || !vid) { socket.emit('resumeFailed'); return; }
    const side = room.aVid === vid ? 'a' : room.bVid === vid ? 'b' : null;
    if (!side) { socket.emit('resumeFailed'); return; }
    if (room.connected[side] && room[side] !== socket.id) {
      const oldSock = io.of('/').sockets.get(room[side]);
      if (oldSock) oldSock.disconnect(true);
    }
    clearTimeout(room.graceTimers[side]);
    room.connected[side] = true;
    const oldUser = users.get(room[side]) || [...users.values()].find(u => u.visitorId === vid) || {};
    const fresh = users.get(socket.id) || {};
    const nu = { ...oldUser, socketId: socket.id, visitorId: vid, roomId: room.id, disconnected: false };
    nu.sessionId = String(data.sessionId || oldUser.sessionId || '').slice(0, 80);
    const cc = String(data.countryCode || '').toUpperCase();
    if (/^[A-Z]{2}$/.test(cc)) nu.country = cc;
    if (data.showCountry !== undefined) nu.showCountry = !!data.showCountry;
    if (Array.isArray(data.interests)) nu.interests = data.interests.map(s2 => String(s2).slice(0, 30)).slice(0, 5);
    if (data.preferSameCountry !== undefined) nu.preferSameCountry = !!data.preferSameCountry;
    if (data.regionPref) nu.regionPref = data.regionPref;
    nu.ipHash = fresh.ipHash || oldUser.ipHash; nu.fpHash = fresh.fpHash || oldUser.fpHash;
    nu.evidence = { ...(oldUser.evidence || {}), ...(fresh.evidence || {}) };
    nu.clientHints = { ...(oldUser.clientHints || {}), ...(fresh.clientHints || {}) };
    applyClientHints(nu, data);
    nu.msgTimes = oldUser.msgTimes || []; nu.skipTimes = oldUser.skipTimes || [];
    users.set(socket.id, nu);
    if (oldUser.socketId && oldUser.socketId !== socket.id) users.delete(oldUser.socketId);
    room[side] = socket.id;
    const o = otherSide(side);
    const partnerUser = users.get(room[o]) || {};
    const partnerVid = o === 'a' ? room.aVid : room.bVid;
    socket.emit('resumed', {
      roomId: room.id,
      partner: {
        country: partnerUser.showCountry ? (partnerUser.country || 'XX') : 'XX',
        flag: partnerUser.showCountry ? flagEmoji(partnerUser.country || 'XX') : '🌍',
        anonymousId: anonLabel(partnerVid),
        partnerVisitorId: partnerVid,
        commonInterests: [],
      },
    });
    socket.emit('wroteState', { you: room.wrote[side], partner: room.wrote[o] });
    if (room.connected[o]) io.to(room[o]).emit('partnerPresence', { state: 'online' });
    if (room.game) broadcastGame(room);
  });

  // ------------------------------------------------------------ games
  socket.on('gameInvite', (data = {}) => {
    const ctx = partnerOf(socket); if (!ctx) return;
    const game = GAME_TYPES.has(data.game) ? data.game : null;
    if (!game) return;
    io.to(ctx.partnerId).emit('gameInvite', { game, from: ctx.side });
  });
  socket.on('gameInviteResponse', (data = {}) => {
    const ctx = partnerOf(socket); if (!ctx) return;
    if (!data.accept) { io.to(ctx.partnerId).emit('gameDeclined', { game: data.game }); return; }
    const game = GAME_TYPES.has(data.game) ? data.game : 'ttt';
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
    if (!u) return;
    if (u.roomId && rooms.has(u.roomId)) {
      const room = rooms.get(u.roomId);
      const side = room.a === socket.id ? 'a' : (room.b === socket.id ? 'b' : null);
      if (side) {
        room.connected[side] = false;
        u.disconnected = true;
        const o = otherSide(side);
        if (room.connected[o]) io.to(room[o]).emit('partnerPresence', { state: 'reconnecting' });
        clearTimeout(room.graceTimers[side]);
        const discSocketId = socket.id;
        room.graceTimers[side] = setTimeout(() => {
          if (rooms.has(room.id) && !room.connected[side]) {
            endRoom(room, 'disconnected', discSocketId);
          }
          users.delete(discSocketId);
        }, 30000);
      } else {
        users.delete(socket.id);
      }
    } else {
      users.delete(socket.id);
    }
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
  // The offender is the sender (ctx.me); the partner is the victim/witness.
  const offender = ctx.me;
  const partnerVid = ctx.side === 'a' ? ctx.room.bVid : ctx.room.aVid;
  const reportedEvidence = (ctx.room.evidence && ctx.room.evidence[ctx.side]) || snapshotEvidence(offender, offender.visitorId);
  const report = {
    id: crypto.randomUUID(), reason, details: note,
    reporterVisitorId: 'system-filter', reportedVisitorId: offender.visitorId,
    reportedIpHash: offender.ipHash, reportedFpHash: offender.fpHash,
    reportedCountry: offender.country,
    reportedEvidence: encryptEvidence(reportedEvidence),
    reporterEvidence: encryptEvidence(snapshotEvidence(ctx.partner, partnerVid)),
    transcript: [], status: 'pending',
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
  let reportedVid = null, reportedUser = null, roomId = null, room = null, partnerSocketId = null, lastEvidence = null;
  const ctx = partnerOf(socket);
  if (ctx) {
    room = ctx.room; roomId = room.id;
    partnerSocketId = ctx.partnerId; reportedUser = ctx.partner;
    reportedVid = ctx.side === 'a' ? room.bVid : room.aVid;
  } else {
    const last = lastRoomBySocket.get(socket.id);
    if (last && Date.now() - last.endedAt < 30 * 60e3) { reportedVid = last.partnerVisitorId; roomId = last.roomId; lastEvidence = last.evidencePartner || null; }
  }
  if (!reportedVid || reportedVid === u.visitorId) { socket.emit('systemError', { code: 'cannot_report' }); return; }
  if (!reportedUser) {
    for (const usr of users.values()) if (usr.visitorId === reportedVid) { reportedUser = usr; break; }
  }
  let reportedEvidence = null;
  if (room && room.evidence) reportedEvidence = room.evidence[reportedVid === room.aVid ? 'a' : 'b'] || null;
  if (!reportedEvidence) reportedEvidence = lastEvidence || snapshotEvidence(reportedUser, reportedVid);
  const reporterEvidence = snapshotEvidence(u, u.visitorId);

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
    reportedIpHash: reportedUser ? reportedUser.ipHash : (reportedEvidence ? reportedEvidence.ipHash : u.ipHash),
    reportedFpHash: reportedUser ? reportedUser.fpHash : (reportedEvidence ? reportedEvidence.fpHash : u.fpHash),
    reportedCountry: reportedUser ? reportedUser.country : (reportedEvidence ? reportedEvidence.country : 'XX'),
    reportedEvidence: encryptEvidence(reportedEvidence),
    reporterEvidence: encryptEvidence(reporterEvidence),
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

// ------------------------------------------------------------ games (server-authoritative)
// Reimplemented from the observed game list/mechanics (names, groups, blurbs are
// functional labels). All choices that must stay secret (RPS picks, sea-battle
// ships, the lie in Two truths, the word in 20 questions, timing targets) are
// held on the server and only revealed per-player by publicGame().
const GAME_TYPES = new Set([
  'tot','wyr','ttl','q20','story',
  'pairs','pairs6','dash50','dash100','five50','five100','ttt','fourinarow','rps','dots','sea',
  'pulse','pour','spill','quickdraw','stop5','stopseen','halves','cut','dodge','flash','flash4','flash5','bounce'
]);
// NOTE: 'guess' (our earlier Number Duel) is kept playable for old clients.
GAME_TYPES.add('guess');

const otherSide = s => (s === 'a' ? 'b' : 'a');
const clone = o => JSON.parse(JSON.stringify(o));
function shuffleArr(a) {
  const r = [...a];
  for (let i = r.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [r[i], r[j]] = [r[j], r[i]]; }
  return r;
}
const PAIR_EMOJIS = ['🍎','🚀','🐶','🎸','🌸','⚽','🍕','🦉','🎈','🐙','🍩','🚲'];
const TOT_PAIRS = [
  ['Cats','Dogs'],['Beach','Mountains'],['City','Countryside'],['Tea','Coffee'],['Summer','Winter'],
  ['Books','Movies'],['Morning person','Night owl'],['Sweet','Savoury'],['Train','Plane'],['Socks','Shoes'],
  ['Singing','Dancing'],['Saving money','Spending money'],['Planned trip','Last-minute trip'],['Window seat','Aisle seat'],
  ['Photos','Videos'],['Texting','Calling'],['Comedy','Horror'],['Spicy','Mild']
];
const WYR_PAIRS = [
  ['Always arrive 10 minutes late','Always arrive 20 minutes early'],
  ['Never use social media again','Never watch a series again'],
  ['Live without music','Live without films'],
  ['Always speak every language badly','Be fluent in one language'],
  ['Fly everywhere','Never fly again'],
  ['Know the date of your death','Know how you will die'],
  ['Always lose your phone','Always lose your keys'],
  ['Live in a treehouse','Live in a lighthouse'],
  ['Always sing instead of speak','Always dance everywhere'],
  ['A year of free food','A year of free travel'],
  ['Be able to fly','Be invisible'],
  ['Fight a duck-sized horse','Fight a horse-sized duck'],
  ['Always itchy socks','Always wet shoes'],
  ['Only whisper','Only shout'],
  ['Eat the same meal forever','Never eat your favourite meal again'],
  ['Know all languages','Play every instrument']
];

function genShips() {
  const ships = [];
  const used = new Set();
  for (const len of [3, 2, 2]) {
    let placed = false, guard = 0;
    while (!placed && guard++ < 200) {
      const horiz = Math.random() < 0.5;
      const x = Math.floor(Math.random() * (horiz ? 6 - len + 1 : 6));
      const y = Math.floor(Math.random() * (horiz ? 6 : 6 - len + 1));
      const cells = Array.from({ length: len }, (_, i) => (horiz ? x + i : x) + (horiz ? y : y + i) * 6);
      if (cells.some(c => used.has(c))) continue;
      cells.forEach(c => used.add(c));
      ships.push(cells); placed = true;
    }
  }
  return ships;
}
function pairsDeck(nPairs) {
  return shuffleArr(PAIR_EMOJIS.slice(0, nPairs).flatMap(e => [e, e]));
}
function numGrid(n) { return shuffleArr(Array.from({ length: n }, (_, i) => i + 1)); }

function newGameState(type, room) {
  const now = Date.now();
  const base = { type, winner: null };
  switch (type) {
    case 'tot': case 'wyr':
      return { ...base, round: 1, totalRounds: 5, promptIdx: Math.floor(Math.random() * (type === 'tot' ? TOT_PAIRS.length : WYR_PAIRS.length)),
        choices: {}, revealed: false, matched: null, nextVotes: {}, scores: { a: 0, b: 0 } };
    case 'ttl': {
      room._ttlRound = (room._ttlRound || 0) + 1;
      return { ...base, liar: room._ttlRound % 2 ? 'a' : 'b', phase: 'write', statements: null, guess: null, scores: room._ttlScores || (room._ttlScores = { a: 0, b: 0 }) };
    }
    case 'q20': {
      room._qRound = (room._qRound || 0) + 1;
      return { ...base, thinker: room._qRound % 2 ? 'a' : 'b', phase: 'setup', secret: null, questions: [], pending: null, guess: null };
    }
    case 'story':
      return { ...base, seq: [], turn: 'a', total: 10 };
    case 'pairs': case 'pairs6': {
      const nPairs = type === 'pairs' ? 8 : 12;
      const values = pairsDeck(nPairs);
      const mk = () => ({ flips: [], matched: {}, moves: 0, finished: false, finishAt: null, pending: null });
      return { ...base, values, players: { a: mk(), b: mk() } };
    }
    case 'dash50': case 'dash100': {
      const n = type === 'dash50' ? 50 : 100;
      return { ...base, n, startTs: now, grids: { a: numGrid(n), b: numGrid(n) }, next: { a: 1, b: 1 }, finished: { a: null, b: null } };
    }
    case 'five50': case 'five100': {
      const n = type === 'five50' ? 50 : 100;
      return { ...base, n, grids: { a: numGrid(n), b: numGrid(n) }, targets: shuffleArr(Array.from({ length: n }, (_, i) => i + 1)).slice(0, 5),
        roundIdx: 0, roundDeadline: now + 4000, roundWinner: null, nextVotes: {}, scores: { a: 0, b: 0 } };
    }
    case 'ttt': return { ...base, board: Array(9).fill(null), turn: 'a' };
    case 'fourinarow': return { ...base, cols: 7, rows: 6, board: Array(42).fill(null), turn: 'a' };
    case 'rps': return { ...base, choices: {}, result: null, _choices: {} };
    case 'dots':
      return { ...base, h: Array.from({ length: 3 }, () => Array(4).fill(false)), v: Array.from({ length: 4 }, () => Array(3).fill(false)),
        boxes: Array(9).fill(null), turn: 'a' };
    case 'sea':
      return { ...base, phase: 'battle', ships: { a: genShips(), b: genShips() }, shots: { a: {}, b: {} }, turn: 'a' };
    case 'pulse':
      return { ...base, startTs: now, beatMs: 650, beats: 8, taps: { a: [], b: [] } };
    case 'pour':
      return { ...base, startTs: now, rate: 35, target: 62 + Math.floor(Math.random() * 24), stops: {} };
    case 'spill':
      return { ...base, fill: 0, turn: 'a' };
    case 'quickdraw':
      return { ...base, goTs: now + 1500 + Math.floor(Math.random() * 2500), taps: {}, falseStart: null };
    case 'stop5': return { ...base, startTs: now, target: 5, stops: {} };
    case 'stopseen': return { ...base, startTs: now, target: 10, stops: {} };
    case 'halves':
      return { ...base, cuts: {} };
    case 'cut':
      return { ...base, phase: 'cut', round: 1, cutter: 'a', cutPct: null, choice: null, lastPiece: null, scores: { a: 0, b: 0 } };
    case 'dodge':
      return { ...base, startTs: now, stepMs: 750, totalSteps: 16, obstacles: Array.from({ length: 16 }, () => Math.floor(Math.random() * 3)),
        lanes: { a: 1, b: 1 }, records: { a: {}, b: {} } };
    case 'flash': case 'flash4': case 'flash5': {
      const size = type === 'flash' ? 3 : type === 'flash4' ? 4 : 5;
      const seqLen = size + 3;
      const seq = Array.from({ length: seqLen }, () => Math.floor(Math.random() * size * size));
      return { ...base, size, seq, showUntil: now + seqLen * 650 + 400, phase: 'show',
        progress: { a: { idx: 0, finished: false }, b: { idx: 0, finished: false } } };
    }
    case 'bounce':
      return { ...base, target: { x: 66 + Math.floor(Math.random() * 24), y: 14 + Math.floor(Math.random() * 20) },
        attempts: { a: 0, b: 0 }, best: { a: null, b: null }, lastShot: { a: null, b: null } };
    case 'guess':
      return { ...base, secret: 1 + Math.floor(Math.random() * 100), turn: 'a', guesses: [] };
    default:
      return { ...base, board: Array(9).fill(null), turn: 'a', type: 'ttt' };
  }
}

function publicGame(room, side) {
  const g = room.game; if (!g) return null;
  const o = otherSide(side);
  const out = clone(g);
  for (const k of Object.keys(out)) if (k.startsWith('_')) delete out[k];
  delete out._choices;
  switch (g.type) {
    case 'rps':
      if (!g.result) out.choices = {};
      else out.choices = g._choices || {};
      break;
    case 'tot': case 'wyr':
      if (!g.revealed) out.choices = {};
      break;
    case 'ttl':
      if (g.statements && side !== g.liar) out.statements = g.statements.map(s => ({ text: s.text }));
      break;
    case 'q20':
      if (side !== g.thinker && g.phase !== 'done') out.secret = null;
      break;
    case 'sea': {
      const myShips = g.ships[side].flat();
      const hitsOnMe = Object.entries(g.shots[o]).filter(([, h]) => h).length;
      out.myShips = myShips;
      out.myShots = g.shots[side];       // my shots at the opponent (cell -> hit?)
      out.theirShots = g.shots[o];       // opponent shots at me
      out.hitsOnOpponent = Object.values(g.shots[side]).filter(Boolean).length;
      out.hitsOnMe = hitsOnMe;
      delete out.ships; delete out.shots;
      break;
    }
    case 'pairs': case 'pairs6': {
      const mine = g.players[side], theirs = g.players[o];
      const now = Date.now();
      const visible = new Set(Object.keys(mine.matched).map(Number));
      mine.flips.forEach(i => visible.add(i));
      if (mine.pending && now <= mine.pending.until) mine.pending.idx.forEach(i => visible.add(i));
      out.myBoard = g.values.map((v, i) => (visible.has(i) ? v : null));
      out.myMoves = mine.moves;
      out.myMatched = Object.keys(mine.matched).length;
      out.myFinished = mine.finished;
      out.pendingUntil = mine.pending ? mine.pending.until : null;
      out.myMatchedIdx = Object.keys(mine.matched).map(Number);
      out.partner = { moves: theirs.moves, matched: Object.keys(theirs.matched).length, finished: theirs.finished };
      delete out.values; delete out.players;
      break;
    }
    case 'dash50': case 'dash100': {
      out.myGrid = g.grids[side];
      out.myNext = g.next[side];
      out.partnerNext = g.next[o];
      delete out.grids; delete out.next;
      break;
    }
    case 'five50': case 'five100': {
      out.myGrid = g.grids[side];
      out.currentTarget = g.roundWinner ? null : g.targets[g.roundIdx];
      out.revealedTarget = g.roundWinner ? g.targets[g.roundIdx] : null;
      delete out.grids; delete out.targets;
      break;
    }
    case 'flash': case 'flash4': case 'flash5':
      // sequence is shown to each player for their own attempt; progress of partner only
      out.partnerProgress = g.progress[o].idx;
      out.partnerFinished = g.progress[o].finished;
      delete out.progress;
      out.myProgress = g.progress[side].idx;
      out.myFinished = g.progress[side].finished;
      break;
    default:
      break;
  }
  return out;
}
function broadcastGame(room) {
  if (!room.game) return;
  const now = Date.now();
  io.to(room.a).emit('gameState', { ...publicGame(room, 'a'), youAre: 'a', serverNow: now });
  io.to(room.b).emit('gameState', { ...publicGame(room, 'b'), youAre: 'b', serverNow: now });
}

function compareWinner(aVal, bVal, lowerBetter = true) {
  if (aVal === bVal) return 'draw';
  return (lowerBetter ? aVal < bVal : aVal > bVal) ? 'a' : 'b';
}
function simulateShot(angleDeg, power, target) {
  let x = 8, y = 88;
  const rad = (angleDeg * Math.PI) / 180;
  const speed = power * 0.55;
  let vx = Math.cos(rad) * speed, vy = Math.sin(rad) * speed;
  const pts = [{ x: Math.round(x), y: Math.round(y) }];
  const dt = 1 / 60, g = 55;
  let minDist = Infinity;
  for (let i = 0; i < 360; i++) {
    vy += g * dt; x += vx * dt; y += vy * dt;
    if (x < 2) { x = 2; vx = Math.abs(vx) * 0.9; }
    if (x > 98) { x = 98; vx = -Math.abs(vx) * 0.9; }
    if (y < 2) { y = 2; vy = Math.abs(vy) * 0.9; }
    if (y > 96) { y = 96; if (Math.abs(vy) < 14) break; vy = -Math.abs(vy) * 0.72; vx *= 0.94; }
    const d = Math.hypot(x - target.x, y - target.y);
    if (d < minDist) minDist = d;
    if (i % 2 === 0) pts.push({ x: Math.round(x * 10) / 10, y: Math.round(y * 10) / 10 });
    if (Math.hypot(vx, vy) < 3 && y > 90) break;
  }
  return { points: pts, dist: Math.round(minDist * 10) / 10 };
}

function applyGameMove(ctx, data) {
  const g = ctx.room.game; if (!g) return;
  const side = ctx.side, o = otherSide(side), now = Date.now();
  const done = () => broadcastGame(ctx.room);

  switch (g.type) {
    case 'tot': case 'wyr': {
      if (g.winner) return;
      if (g.revealed) {
        if (!data.next) return;
        g.nextVotes[side] = true;
        if (g.nextVotes.a && g.nextVotes.b) {
          g.round++;
          if (g.round > g.totalRounds) g.winner = compareWinner(g.scores.a, g.scores.b, false);
          else {
            const len = g.type === 'tot' ? TOT_PAIRS.length : WYR_PAIRS.length;
            let ni; do { ni = Math.floor(Math.random() * len); } while (ni === g.promptIdx && len > 1);
            g.promptIdx = ni; g.choices = {}; g.nextVotes = {}; g.revealed = false; g.matched = null;
          }
        }
        return done();
      }
      const c = Number(data.choice);
      if (![0, 1].includes(c) || side in g.choices) return;
      g.choices[side] = c;
      if ('a' in g.choices && 'b' in g.choices) {
        g.revealed = true;
        g.matched = g.choices.a === g.choices.b;
        if (g.matched) { g.scores.a++; g.scores.b++; }
      }
      return done();
    }
    case 'ttl': {
      if (g.phase === 'write') {
        if (side !== g.liar) return;
        const texts = Array.isArray(data.statements) ? data.statements.map(s => String(s).trim().slice(0, 120)).filter(Boolean) : [];
        const lieIndex = Number(data.lieIndex);
        if (texts.length !== 3 || ![0, 1, 2].includes(lieIndex)) return;
        g.statements = shuffleArr(texts.map((text, i) => ({ text, lie: i === lieIndex })));
        g.phase = 'guess';
        return done();
      }
      if (g.phase === 'guess') {
        if (side === g.liar) return;
        const gi = Number(data.guessIndex);
        if (![0, 1, 2].includes(gi)) return;
        g.guess = gi;
        const correct = g.statements[gi] && g.statements[gi].lie;
        const scorer = correct ? side : g.liar;
        g.scores[scorer]++;
        g.phase = 'revealed';
        g.winner = scorer; // round winner (rematch swaps roles)
        return done();
      }
      return;
    }
    case 'q20': {
      if (g.phase === 'setup') {
        if (side !== g.thinker) return;
        const word = String(data.word || '').trim().toLowerCase().slice(0, 40);
        if (!word) return;
        g.secret = word; g.phase = 'asking';
        return done();
      }
      if (g.phase !== 'asking') return;
      const guesser = otherSide(g.thinker);
      if (side === guesser) {
        if (data.guess !== undefined) {
          const guess = String(data.guess || '').trim().toLowerCase();
          if (guess && (guess === g.secret || (g.secret.length > 3 && guess.includes(g.secret)) || (guess.length > 3 && g.secret.includes(guess)))) {
            g.guess = guess; g.phase = 'done'; g.winner = guesser;
          }
          return done();
        }
        if (g.pending !== null) return;
        const q = String(data.question || '').trim().slice(0, 200);
        if (!q) return;
        g.questions.push({ text: q, answer: null });
        g.pending = g.questions.length - 1;
        return done();
      }
      if (side === g.thinker && g.pending !== null && ['yes', 'no', 'close'].includes(data.answer)) {
        g.questions[g.pending].answer = data.answer;
        const asked = g.questions.filter(q => q.answer).length;
        g.pending = null;
        if (asked >= 20) { g.phase = 'done'; g.winner = g.thinker; }
        return done();
      }
      return;
    }
    case 'story': {
      if (g.winner || g.turn !== side) return;
      const emoji = String(data.emoji || '').slice(0, 4).trim();
      if (!emoji) return;
      g.seq.push({ by: side, emoji });
      g.turn = o;
      if (g.seq.length >= g.total) g.winner = 'done';
      return done();
    }
    case 'pairs': case 'pairs6': {
      const pp = g.players[side];
      if (pp.finished) return;
      if (pp.pending && now > pp.pending.until) { pp.flips = []; pp.pending = null; }
      const idx = Number(data.index);
      if (!Number.isInteger(idx) || idx < 0 || idx >= g.values.length) return;
      if (pp.matched[idx] !== undefined || pp.flips.includes(idx) || pp.pending) return;
      pp.flips.push(idx);
      if (pp.flips.length === 2) {
        pp.moves++;
        const [x, y] = pp.flips;
        if (g.values[x] === g.values[y]) {
          pp.matched[x] = true; pp.matched[y] = true; pp.flips = [];
          if (Object.keys(pp.matched).length === g.values.length) { pp.finished = true; pp.finishAt = now; }
        } else {
          pp.pending = { idx: [x, y], until: now + 950 };
        }
      }
      if (g.players.a.finished && g.players.b.finished) g.winner = compareWinner(g.players.a.moves, g.players.b.moves, true);
      return done();
    }
    case 'dash50': case 'dash100': {
      if (g.finished[side]) return;
      const idx = Number(data.index);
      if (!Number.isInteger(idx) || idx < 0 || idx >= g.n) return;
      if (g.grids[side][idx] !== g.next[side]) return;
      g.next[side]++;
      if (g.next[side] > g.n) {
        g.finished[side] = now;
        if (g.finished.a && g.finished.b) g.winner = compareWinner(g.finished.a - g.startTs, g.finished.b - g.startTs, true);
      }
      return done();
    }
    case 'five50': case 'five100': {
      if (g.winner) return;
      if (g.roundWinner) {
        if (!data.next) return;
        g.nextVotes[side] = true;
        if (g.nextVotes.a && g.nextVotes.b) advanceFive(g, ctx.room);
        return done();
      }
      if (now > g.roundDeadline && data.claim) { g.roundWinner = 'timeout'; return done(); }
      if (now > g.roundDeadline) return;
      const idx = Number(data.index);
      if (!Number.isInteger(idx) || idx < 0 || idx >= g.n) return;
      if (g.grids[side][idx] !== g.targets[g.roundIdx]) return;
      g.scores[side]++; g.roundWinner = side;
      return done();
    }
    case 'ttt': {
      if (g.winner || g.turn !== side) return;
      const i = Number(data.index);
      if (!Number.isInteger(i) || i < 0 || i > 8 || g.board[i]) return;
      g.board[i] = side;
      const lines = [[0,1,2],[3,4,5],[6,7,8],[0,3,6],[1,4,7],[2,5,8],[0,4,8],[2,4,6]];
      if (lines.some(L => L.every(c => g.board[c] === side))) g.winner = side;
      else if (g.board.every(Boolean)) g.winner = 'draw';
      else g.turn = o;
      return done();
    }
    case 'fourinarow': {
      if (g.winner || g.turn !== side) return;
      const col = Number(data.col);
      if (!Number.isInteger(col) || col < 0 || col > 6) return;
      let row = -1;
      for (let r = 5; r >= 0; r--) if (!g.board[r * 7 + col]) { row = r; break; }
      if (row < 0) return;
      g.board[row * 7 + col] = side;
      const dirs = [[1,0],[0,1],[1,1],[1,-1]];
      let win = false;
      for (const [dx, dy] of dirs) {
        let count = 1;
        for (const sgn of [1, -1]) {
          let x = col + dx * sgn, y = row + dy * sgn;
          while (x >= 0 && x < 7 && y >= 0 && y < 6 && g.board[y * 7 + x] === side) { count++; x += dx * sgn; y += dy * sgn; }
        }
        if (count >= 4) { win = true; break; }
      }
      if (win) g.winner = side;
      else if (g.board.every(Boolean)) g.winner = 'draw';
      else g.turn = o;
      return done();
    }
    case 'rps': {
      if (g.result) return;
      const choice = ['rock', 'paper', 'scissors'].includes(data.choice) ? data.choice : null;
      if (!choice) return;
      g._choices[side] = choice;
      if (g._choices.a && g._choices.b) {
        g.choices = { ...g._choices };
        const beats = { rock: 'scissors', scissors: 'paper', paper: 'rock' };
        g.result = g._choices.a === g._choices.b ? 'draw' : (beats[g._choices.a] === g._choices.b ? 'a' : 'b');
      }
      return done();
    }
    case 'dots': {
      if (g.winner || g.turn !== side) return;
      const dir = data.dir, x = Number(data.x), y = Number(data.y);
      const boxComplete = (bx, by) => bx >= 0 && bx < 3 && by >= 0 && by < 3 && g.h[bx][by] && g.h[bx][by + 1] && g.v[bx][by] && g.v[bx + 1][by];
      let boxesToCheck = [];
      if (dir === 'h') {
        if (!(x >= 0 && x < 3 && y >= 0 && y < 4) || g.h[x][y]) return;
        g.h[x][y] = true; boxesToCheck = [[x, y - 1], [x, y]];
      } else if (dir === 'v') {
        if (!(x >= 0 && x < 4 && y >= 0 && y < 3) || g.v[x][y]) return;
        g.v[x][y] = true; boxesToCheck = [[x - 1, y], [x, y]];
      } else return;
      let made = false;
      for (const [bx, by] of boxesToCheck) {
        if (boxComplete(bx, by) && !g.boxes[by * 3 + bx]) { g.boxes[by * 3 + bx] = side; made = true; }
      }
      if (g.boxes.every(Boolean)) {
        const ca = g.boxes.filter(b => b === 'a').length, cb = g.boxes.filter(b => b === 'b').length;
        g.winner = ca === cb ? 'draw' : (ca > cb ? 'a' : 'b');
      } else if (!made) g.turn = o;
      return done();
    }
    case 'sea': {
      if (g.winner || g.turn !== side) return;
      const cell = Number(data.cell);
      if (!Number.isInteger(cell) || cell < 0 || cell > 35 || (cell in g.shots[side])) return;
      const hit = g.ships[o].flat().includes(cell);
      g.shots[side][cell] = hit;
      if (Object.values(g.shots[side]).filter(Boolean).length >= 7) { g.winner = side; g.phase = 'done'; }
      else g.turn = o;
      return done();
    }
    case 'pulse': {
      if (g.winner || g.taps[side].length >= g.beats) return;
      const elapsed = now - g.startTs;
      const nearest = Math.round(elapsed / g.beatMs) * g.beatMs;
      g.taps[side].push(Math.abs(elapsed - nearest));
      if (g.taps.a.length >= g.beats && g.taps.b.length >= g.beats) {
        const avg = s2 => g.taps[s2].reduce((t, v) => t + v, 0) / g.taps[s2].length;
        g.winner = compareWinner(Math.round(avg('a')), Math.round(avg('b')), true);
      }
      return done();
    }
    case 'pour': {
      if (g.stops[side]) return;
      const pct = Math.min(100, ((now - g.startTs) / 1000) * g.rate);
      g.stops[side] = { pct: Math.round(pct * 10) / 10, diff: Math.round(Math.abs(pct - g.target) * 10) / 10 };
      if (g.stops.a && g.stops.b) g.winner = compareWinner(g.stops.a.diff, g.stops.b.diff, true);
      return done();
    }
    case 'spill': {
      if (g.winner || g.turn !== side || !data.pour) return;
      g.fill += 8 + Math.floor(Math.random() * 11);
      if (g.fill >= 100) g.winner = o;
      else g.turn = o;
      return done();
    }
    case 'quickdraw': {
      if (g.winner || g.taps[side] !== undefined) return;
      if (now < g.goTs) { g.falseStart = side; g.winner = o; return done(); }
      g.taps[side] = now - g.goTs;
      if (g.taps.a !== undefined && g.taps.b !== undefined) g.winner = compareWinner(g.taps.a, g.taps.b, true);
      return done();
    }
    case 'stop5': case 'stopseen': {
      if (g.stops[side]) return;
      const elapsed = (now - g.startTs) / 1000;
      g.stops[side] = { elapsed: Math.round(elapsed * 100) / 100, diff: Math.round(Math.abs(elapsed - g.target) * 100) / 100 };
      if (g.stops.a && g.stops.b) g.winner = compareWinner(g.stops.a.diff, g.stops.b.diff, true);
      return done();
    }
    case 'halves': {
      if (g.cuts[side] !== undefined) return;
      const pct = Math.max(5, Math.min(95, Number(data.pct)));
      if (!Number.isFinite(pct)) return;
      g.cuts[side] = { pct, diff: Math.abs(pct - 50) };
      if (g.cuts.a && g.cuts.b) g.winner = compareWinner(g.cuts.a.diff, g.cuts.b.diff, true);
      return done();
    }
    case 'cut': {
      if (g.winner) return;
      if (g.phase === 'cut') {
        if (side !== g.cutter) return;
        const pct = Math.max(15, Math.min(85, Number(data.pct)));
        if (!Number.isFinite(pct)) return;
        g.cutPct = pct; g.phase = 'choose';
        return done();
      }
      if (g.phase === 'choose') {
        const chooser = otherSide(g.cutter);
        if (side !== chooser || !['left', 'right'].includes(data.side)) return;
        const piece = data.side === 'left' ? g.cutPct : 100 - g.cutPct;
        g.choice = data.side;
        g.lastPiece = Math.round(piece * 10) / 10;
        g.scores[chooser] += piece;
        g.scores[g.cutter] += 100 - piece;
        if (g.round === 1) {
          g.round = 2; g.cutter = chooser; g.cutPct = null; g.choice = null; g.phase = 'cut';
        } else {
          g.phase = 'done';
          g.winner = compareWinner(Math.round(g.scores.a * 10), Math.round(g.scores.b * 10), false);
        }
        return done();
      }
      return;
    }
    case 'dodge': {
      const step = Number(data.step), lane = Number(data.lane);
      if (!Number.isInteger(step) || step < 0 || step >= g.totalSteps) return;
      if (!Number.isInteger(lane) || lane < 0 || lane > 2) return;
      if (g.records[side][step]) return;
      const t0 = g.startTs + step * g.stepMs - 250, t1 = g.startTs + (step + 1) * g.stepMs + 450;
      if (now < t0 || now > t1) return;
      g.records[side][step] = { lane, hit: lane === g.obstacles[step] };
      g.lanes[side] = lane;
      const countHits = s2 => Object.values(g.records[s2]).filter(r => r.hit).length;
      if (Object.keys(g.records.a).length >= g.totalSteps && Object.keys(g.records.b).length >= g.totalSteps) {
        g.winner = compareWinner(countHits('a'), countHits('b'), true);
      }
      return done();
    }
    case 'flash': case 'flash4': case 'flash5': {
      if (g.phase === 'show' && now < g.showUntil) return;
      if (g.phase === 'show') g.phase = 'repeat';
      const pr = g.progress[side];
      if (pr.finished) return;
      const idx = Number(data.index);
      if (!Number.isInteger(idx) || idx < 0 || idx >= g.size * g.size) return;
      if (idx === g.seq[pr.idx]) {
        pr.idx++;
        if (pr.idx >= g.seq.length) pr.finished = true;
      } else pr.finished = true;
      if (g.progress.a.finished && g.progress.b.finished) g.winner = compareWinner(g.progress.a.idx, g.progress.b.idx, false);
      return done();
    }
    case 'bounce': {
      if (g.winner || g.attempts[side] >= 5) return;
      const angle = Math.max(-85, Math.min(-5, Number(data.angle)));
      const power = Math.max(30, Math.min(100, Number(data.power)));
      if (!Number.isFinite(angle) || !Number.isFinite(power)) return;
      g.attempts[side]++;
      const sim = simulateShot(angle, power, g.target);
      let dist = sim.dist;
      if (dist <= 4) dist = 0;
      if (g.best[side] === null || dist < g.best[side]) g.best[side] = dist;
      g.lastShot[side] = { points: sim.points, dist, angle, power };
      if (g.attempts.a >= 5 && g.attempts.b >= 5) g.winner = compareWinner(g.best.a, g.best.b, true);
      return done();
    }
    case 'guess': {
      if (g.winner || g.turn !== side) return;
      const v = Number(data.value);
      if (!Number.isInteger(v) || v < 1 || v > 100) return;
      const hint = v === g.secret ? 'correct' : (v < g.secret ? 'higher' : 'lower');
      g.guesses.push({ by: side, value: v, hint });
      if (hint === 'correct') g.winner = side;
      else g.turn = o;
      return done();
    }
    default:
      return;
  }
}
function advanceFive(g, room) {
  g.roundIdx++;
  g.nextVotes = {}; g.roundWinner = null;
  if (g.roundIdx >= 5) g.winner = compareWinner(g.scores.a, g.scores.b, false);
  else g.roundDeadline = Date.now() + 4000;
}


server.listen(PORT, '0.0.0.0', () => {
  console.log(`StrangerChat listening on http://0.0.0.0:${PORT}`);
  console.log('Admin: /admin — login with OWNER_USERNAME / OWNER_PASSWORD from the environment' + (OWNER_PASSWORD ? '' : ' (not set: owner login disabled)'));
  if (!process.env.BAN_SALT) console.warn('WARNING: BAN_SALT is not set — ban hashing and evidence encryption are using the built-in default salt from the source code. Set a strong BAN_SALT (and preferably EVIDENCE_ENCRYPTION_KEY) in the environment before public launch.');
});
