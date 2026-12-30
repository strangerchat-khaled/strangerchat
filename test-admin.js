/**
 * Moderation/admin test: owner login from env, moderator accounts + permissions,
 * evidence (IP/city/ASN/device) encrypted at rest, review-before-ban flow,
 * auto-filter accuses the actual offender.
 *
 * Run the server first with owner credentials, e.g.:
 *   OWNER_USERNAME=owner OWNER_PASSWORD=... npm start
 * then:
 *   OWNER_USERNAME=owner OWNER_PASSWORD=... npm run test:admin
 */
const fs = require('fs');
const path = require('path');
const { io } = require('socket.io-client');

const BASE = process.env.BASE || `http://127.0.0.1:${process.env.PORT || 3000}`;
const OWNER_USER = process.env.OWNER_USERNAME || 'owner';
const OWNER_PASS = process.env.OWNER_PASSWORD || process.env.ADMIN_PASSWORD || '';
const wait = ms => new Promise(r => setTimeout(r, ms));
let failures = 0;
function check(name, cond, extra) {
  console.log(`${cond ? '✅' : '❌'} ${name}${cond ? '' : (extra !== undefined ? ' — ' + JSON.stringify(extra) : '')}`);
  if (!cond) failures++;
}
function once(socket, event, timeout = 8000) {
  return new Promise((res, rej) => {
    const timer = setTimeout(() => rej(new Error('timeout waiting ' + event)), timeout);
    socket.once(event, (data) => { clearTimeout(timer); res(data); });
  });
}
async function api(method, p, token, body) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = 'Bearer ' + token;
  if (!['GET', 'HEAD'].includes(method)) headers['x-sc-admin'] = '1';
  const res = await fetch(BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data, headers: res.headers };
}
async function login(username, password) {
  const r = await api('POST', '/api/admin/login', null, { username, password });
  return r;
}
function clientWithHeaders(visitorId, headers) {
  const s = io(BASE, { transports: ['websocket'], reconnection: false, extraHeaders: headers });
  s._vid = visitorId;
  return s;
}
const join = (s, vid, country = 'EG') => s.emit('joinQueue', {
  visitorId: vid, sessionId: vid + '-s', countryCode: country,
  interests: [], preferSameCountry: false, showCountry: true, blockedIds: []
});

(async () => {
  console.log('Testing admin/moderation against', BASE);
  if (!OWNER_PASS) { console.error('Set OWNER_PASSWORD in the environment first.'); process.exit(2); }

  // --- public surface: /admin only, no default password anywhere
  const cfg = await fetch(BASE + '/api/admin/config').then(r => r.json()).catch(() => ({}));
  check('admin config hides secrets', cfg && cfg.ownerConfigured === true && !('password' in cfg), cfg);
  const direct = await fetch(BASE + '/admin.html');
  check('/admin.html direct access blocked (404)', direct.status === 404, direct.status);
  const adminPage = await fetch(BASE + '/admin').then(r => r.text());
  check('/admin page serves login form', adminPage.includes('loginUser') && adminPage.includes('تسجيل الدخول'));
  check('no dev password printed on admin page', !adminPage.includes(['admin','123'].join('')) && !adminPage.includes('Dev password'));

  // --- owner login
  const wrong = await login(OWNER_USER, 'definitely-wrong-password');
  check('owner wrong password rejected', wrong.status === 401, wrong.status);
  const ownerLogin = await login(OWNER_USER, OWNER_PASS);
  check('owner login works', !!(ownerLogin.data && ownerLogin.data.token), ownerLogin.status);
  const ownerToken = ownerLogin.data.token;
  check('owner has all permissions', !!(ownerLogin.data.user && ownerLogin.data.user.isOwner));

  // --- create a limited moderator (no banPermanent, no viewEvidence, no unban)
  const modPass = 'ModPass-' + Math.random().toString(36).slice(2, 10) + '!';
  const created = await api('POST', '/api/admin/moderators', ownerToken, {
    username: 'modlimited', displayName: 'مشرف محدود', password: modPass, role: 'moderator',
    permissions: { viewReports: true, reviewReports: true, banTemporary: true, banPermanent: false, unban: false, viewEvidence: false },
    active: true, approved: true,
  });
  check('owner creates moderator', created.status === 200 && created.data.moderator && created.data.moderator.username === 'modlimited', created.data);
  const modId = created.data.moderator && created.data.moderator.id;

  const modLogin = await login('modlimited', modPass);
  check('moderator login works', !!(modLogin.data && modLogin.data.token), modLogin.status);
  const modToken = modLogin.data.token;

  // --- socket pair with connection evidence headers (Cloudflare-style)
  const bad = clientWithHeaders('admintest-bad', {
    'x-forwarded-for': '203.0.113.77', 'cf-ipcountry': 'EG', 'cf-city': 'Cairo',
    'cf-region': 'Cairo Governorate', 'cf-region-code': 'C', 'cf-asn': 'AS21277',
    'cf-isp': 'Test ISP', 'User-Agent': 'AdminTestEvil/2.0 (Android Mobile)'
  });
  const reporter = clientWithHeaders('admintest-reporter', { 'User-Agent': 'AdminTestClean/2.0 (Windows Desktop)' });
  await Promise.all([once(bad, 'connect'), once(reporter, 'connect')]);
  const badMatched = once(bad, 'matched');
  join(reporter, 'admintest-reporter'); join(bad, 'admintest-bad');
  await badMatched;
  const badBannedP = once(bad, 'banned', 10000).catch(() => null);
  bad.emit('sendMessage', { text: 'i will find you and expose your photos, watch out' });
  await wait(400);
  const repP = new Promise(res => reporter.once('reportReceived', res));
  reporter.emit('reportUser', {
    reason: 'threats', details: 'threatened me in chat', block: true,
    transcript: [
      { from: 'partner', text: 'i will find you and expose your photos, watch out', ts: Date.now() },
      { from: 'me', text: 'please stop', ts: Date.now() },
    ],
  });
  const repData = await repP;
  check('threat report accepted for review', !!repData.reportId, repData);

  // --- owner sees full evidence; limited moderator sees it masked
  const ownerReports = await api('GET', '/api/admin/reports', ownerToken);
  const report = (ownerReports.data || []).find(r => r.reportedVisitorId === 'admintest-bad');
  check('owner sees the report', !!report, ownerReports.status);
  if (report) {
    const ev = report.evidence || {};
    check('owner evidence: IP captured', ev.ipAddress === '203.0.113.77', ev);
    check('owner evidence: city captured', ev.city === 'Cairo', ev.city);
    check('owner evidence: ASN captured', String(ev.asn || '').includes('21277'), ev.asn);
    check('owner evidence: device/mobile parsed', ev.deviceType === 'Mobile' && ev.os === 'Android', ev);
  }
  const modReports = await api('GET', '/api/admin/reports', modToken);
  const modReport = (modReports.data || []).find(r => r.reportedVisitorId === 'admintest-bad');
  check('moderator can list reports', !!modReport, modReports.status);
  if (modReport) {
    check('moderator evidence masked without viewEvidence',
      String(modReport.evidence.ipAddress).startsWith('مخفي') && String(modReport.evidence.city).startsWith('مخفي'), modReport.evidence);
    check('moderator still sees transcript to review', Array.isArray(modReport.transcript) && modReport.transcript.length >= 2);
    const patch = await api('PATCH', '/api/admin/reports/' + modReport.id, modToken, { status: 'reviewed', adminNote: 'راجعت الدليل' });
    check('moderator can mark reviewed', patch.status === 200 && patch.data.status === 'reviewed' && patch.data.reviewedBy === 'modlimited', patch.data);
    const permBan = await api('POST', '/api/admin/reports/' + modReport.id + '/ban', modToken, { duration: 'permanent' });
    check('moderator WITHOUT banPermanent cannot permanent-ban (403)', permBan.status === 403, permBan.status);
    const tempBan = await api('POST', '/api/admin/reports/' + modReport.id + '/ban', modToken, { duration: '24h' });
    check('moderator WITH banTemporary can temporary-ban after review', tempBan.status === 200 && tempBan.data.ban && tempBan.data.ban.durationLabel === '24h', tempBan.data);
    const banEvent = await badBannedP;
    check('banned offender notified/kicked', !!banEvent, banEvent);
    if (tempBan.data.ban) {
      const unbanTry = await api('DELETE', '/api/admin/bans/' + tempBan.data.ban.id, modToken);
      check('moderator WITHOUT unban cannot unban (403)', unbanTry.status === 403, unbanTry.status);
      const unbanOk = await api('DELETE', '/api/admin/bans/' + tempBan.data.ban.id, ownerToken);
      check('owner can unban', unbanOk.status === 200, unbanOk.status);
    }
  }

  // --- moderator without any relevant permission
  const mod2Pass = 'ModPass2-' + Math.random().toString(36).slice(2, 10) + '!';
  const created2 = await api('POST', '/api/admin/moderators', ownerToken, {
    username: 'modnoperms', displayName: 'مشرف بدون صلاحيات', password: mod2Pass, permissions: {}, active: true, approved: true,
  });
  const mod2Id = created2.data.moderator && created2.data.moderator.id;
  const mod2Login = await login('modnoperms', mod2Pass);
  const mod2Token = mod2Login.data && mod2Login.data.token;
  check('no-permission moderator can log in but not list reports',
    !!mod2Token && (await api('GET', '/api/admin/reports', mod2Token)).status === 403);
  const escalate = await api('POST', '/api/admin/moderators', mod2Token, { username: 'hacker1', password: 'hackerpass123', permissions: { viewReports: true } });
  check('moderator cannot create moderators (owner only)', escalate.status === 403, escalate.status);
  // owner grants viewEvidence only -> still needs viewReports to see anything
  await api('PATCH', '/api/admin/moderators/' + mod2Id, ownerToken, { permissions: { viewEvidence: true } });
  check('viewEvidence alone does not unlock reports', (await api('GET', '/api/admin/reports', mod2Token)).status === 403);
  await api('PATCH', '/api/admin/moderators/' + mod2Id, ownerToken, { permissions: { viewEvidence: true, viewReports: true } });
  const mod2Reports = await api('GET', '/api/admin/reports', mod2Token);
  const r2 = (mod2Reports.data || []).find(r => r.reportedVisitorId === 'admintest-bad');
  check('after grant, moderator with viewEvidence sees IP', !!r2 && r2.evidence && r2.evidence.ipAddress === '203.0.113.77', r2 && r2.evidence);

  // --- deactivation kills live session + future logins
  await api('PATCH', '/api/admin/moderators/' + modId, ownerToken, { active: false });
  const meAfter = await api('GET', '/api/admin/me', modToken);
  check('deactivated moderator session revoked', meAfter.status === 401, meAfter.status);
  const relogin = await login('modlimited', modPass);
  check('deactivated moderator cannot log in', relogin.status === 401, relogin.status);

  // --- audit log
  const audit = await api('GET', '/api/admin/audit', ownerToken);
  const actions = (audit.data || []).map(a => a.action);
  check('audit log records moderator/ban actions', audit.status === 200 && actions.includes('moderator_create') && actions.includes('ban_create'), actions.slice(0, 8));

  // --- evidence encrypted at rest (no plaintext IP/UA in db.json)
  await wait(900);
  try {
    const raw = fs.readFileSync(path.join(__dirname, 'data', 'db.json'), 'utf8');
    check('db.json has no plaintext offender IP', !raw.includes('203.0.113.77'));
    check('db.json has no plaintext offender user-agent', !raw.includes('AdminTestEvil'));
  } catch (e) { check('db.json readable', false, e.message); }

  // --- auto-filter bans the OFFENDER, not the partner (previous bug)
  const autoBad = clientWithHeaders('autoadmin-bad', { 'x-forwarded-for': '198.51.100.9', 'User-Agent': 'AutoBad/1.0 (Android Mobile)' });
  const autoClean = clientWithHeaders('autoadmin-clean', { 'x-forwarded-for': '198.51.100.10', 'User-Agent': 'AutoClean/1.0 (Windows)' });
  await Promise.all([once(autoBad, 'connect'), once(autoClean, 'connect')]);
  const cleanBannedP = once(autoClean, 'banned', 2000).then(() => 'BANNED').catch(() => 'clean');
  const badBanned2P = once(autoBad, 'banned', 8000).then(() => 'BANNED').catch(() => 'not-banned');
  const mP = once(autoBad, 'matched');
  join(autoClean, 'autoadmin-clean'); join(autoBad, 'autoadmin-bad');
  await mP;
  autoBad.emit('sendMessage', { text: 'child sex' });
  const badResult = await badBanned2P;
  const cleanResult = await cleanBannedP;
  check('auto-filter bans the offender', badResult === 'BANNED', badResult);
  check('auto-filter does NOT ban the innocent partner', cleanResult === 'clean', cleanResult);
  const autoReports = await api('GET', '/api/admin/reports?status=pending', ownerToken);
  const autoReport = (autoReports.data || []).find(r => r.source === 'auto-filter' && r.reportedVisitorId === 'autoadmin-bad');
  check('auto-filter report accuses the sender', !!autoReport, (autoReports.data || []).map(r => r.reportedVisitorId));

  [bad, reporter, autoBad, autoClean].forEach(s => { try { s.disconnect(); } catch {} });
  console.log(failures ? `\n❌ ${failures} failure(s)` : '\n🎉 All admin checks passed');
  process.exit(failures ? 1 : 0);
})().catch(e => { console.error('💥 test crashed:', e.message); process.exit(1); });
