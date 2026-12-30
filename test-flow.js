/**
 * End-to-end smoke test: matching, messaging, typing, a normal report,
 * a critical (minor-safety) report -> instant ban, banned reconnect, admin API.
 * Run:  node server.js &  then  npm run test:flow   (or PORT=xxxx npm run test:flow)
 */
const { io } = require('socket.io-client');
const BASE = process.env.BASE || `http://127.0.0.1:${process.env.PORT || 3000}`;
const wait = (ms) => new Promise(r => setTimeout(r, ms));
let failures = 0;
function check(name, cond) {
  console.log(`${cond ? '✅' : '❌'} ${name}`);
  if (!cond) failures++;
}
function client(visitorId, ua) {
  return io(BASE, { transports: ['websocket'], extraHeaders: { 'User-Agent': ua }, reconnection: false });
}
function once(socket, event, timeout = 6000) {
  return new Promise((res, rej) => {
    const timer = setTimeout(() => rej(new Error('timeout waiting ' + event)), timeout);
    socket.once(event, (data) => { clearTimeout(timer); res(data); });
  });
}
const join = (s, vid, country = 'EG') => s.emit('joinQueue', {
  visitorId: vid, sessionId: vid + '-s', countryCode: country,
  interests: ['music'], preferSameCountry: false, showCountry: true, blockedIds: []
});

(async () => {
  console.log('Testing against', BASE);
  const A = client('test-alice', 'TestBrowser-A/1.0');
  const B = client('test-bob', 'TestBrowser-B/1.0');
  await Promise.all([once(A, 'connect'), once(B, 'connect')]);
  check('both clients connect', true);

  const matchB = once(B, 'matched'); join(A, 'test-alice'); join(B, 'test-bob');
  const mB = await matchB; check('clients matched', !!mB.partner);
  check('partner country shown (EG)', mB.partner.country === 'EG');

  const gotMsg = once(B, 'message');
  const gotTyping = once(B, 'typing');
  A.emit('typing', { isTyping: true });
  const t = await gotTyping; check('typing relayed', t.isTyping === true);
  A.emit('sendMessage', { text: 'hello from alice' });
  const msg = await gotMsg; check('message relayed', msg.text.includes('alice'));

  // normal report from B on A (harassment) -> logged, pair blocked
  const rep = new Promise(res => B.once('reportReceived', res));
  B.emit('reportUser', {
    reason: 'harassment', details: 'test flow', block: true,
    transcript: [{ from: 'partner', text: 'hello from alice', ts: Date.now() }, { from: 'me', text: 'hi', ts: Date.now() }],
  });
  const repData = await rep;
  check('normal report accepted', !!repData.reportId && repData.action === 'queued_for_review');

  // fresh pair for critical test
  const C = client('test-carol', 'TestBrowser-C/1.0');
  const D = client('test-dave-bad', 'TestBrowser-D/1.0');
  await Promise.all([once(C, 'connect'), once(D, 'connect')]);

  // Dave must not be re-matched with Carol? new visitors, fine.
  const matchD = once(D, 'matched'); join(C, 'test-carol'); join(D, 'test-dave-bad');
  await matchD; check('second pair matched', true);

  const carolReport = new Promise(res => C.once('reportReceived', res));
  const daveBanned = new Promise(res => D.once('banned', res));
  C.emit('reportUser', {
    reason: 'minor_safety', details: 'flow test', block: true,
    transcript: [{ from: 'partner', text: '[removed test]', ts: Date.now() }],
  });
  const cr = await carolReport;
  check('critical report -> auto-banned', cr.action === 'banned');
  const banEvent = await Promise.race([daveBanned, wait(3000).then(() => null)]);
  check('banned partner notified/kicked', !!banEvent);

  // Dave tries to come back -> immediate banned event
  const E = client('test-dave-bad', 'TestBrowser-D/1.0');
  const bannedAgain = new Promise(res => E.once('banned', res));
  await once(E, 'connect');
  join(E, 'test-dave-bad');
  const again = await Promise.race([bannedAgain, wait(4000).then(() => null)]);
  check('banned visitor blocked on reconnect', !!again);
  E.disconnect();

  // admin API
  const login = await fetch(BASE + '/api/admin/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-sc-admin': '1' },
    body: JSON.stringify({ username: process.env.OWNER_USERNAME || 'owner', password: process.env.OWNER_PASSWORD || process.env.ADMIN_PASSWORD || '' })
  }).then(r => r.json());
  check('admin login', !!login.token);
  const reports = await fetch(BASE + '/api/admin/reports', { headers: { Authorization: 'Bearer ' + login.token } }).then(r => r.json());
  check('admin sees reports incl. transcript', Array.isArray(reports) && reports.some(r => r.transcript && r.transcript.length));
  const bans = await fetch(BASE + '/api/admin/bans', { headers: { Authorization: 'Bearer ' + login.token } }).then(r => r.json());
  check('admin sees auto-ban record', Array.isArray(bans) && bans.some(b => b.visitorId === 'test-dave-bad'));
  const stats = await fetch(BASE + '/api/stats').then(r => r.json());
  check('public stats endpoint', typeof stats.online === 'number');

  [A, B, C, D].forEach(s => { try { s.disconnect(); } catch {} });
  console.log(failures ? `\n❌ ${failures} failure(s)` : '\n🎉 All checks passed');
  process.exit(failures ? 1 : 0);
})().catch(e => { console.error('💥 test crashed:', e.message); process.exit(1); });
