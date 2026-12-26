'use strict';
// Hamsa email OTP over direct HTTPS (no Firestore write on request, so a
// Firestore 429/quota outage cannot block requesting a code).
// Env on Render, in priority order: MAILJET_API_KEY, MAILJET_SECRET_KEY,
// MAILJET_SENDER_EMAIL (plain-text only, HTTPS). Gmail SMTP
// (GMAIL_SENDER_EMAIL + GMAIL_APP_PASSWORD) is used ONLY when Mailjet is
// not configured: Render's free plan blocks outbound SMTP ports, so an
// SMTP attempt there hangs instead of sending.
// Optional, to mint the Firebase sign-in link after verification:
// FIREBASE_SERVICE_ACCOUNT_JSON (full service-account JSON) and
// FIREBASE_PROJECT (default hamsa-hamdi-app). Without it verify succeeds
// cryptographically but returns no signInLink and the app cannot log in.
const crypto = require('crypto');
const tls = require('tls');
const net = require('net');

const TTL_MS = 10 * 60 * 1000;
const MAX_ATTEMPTS = 5;
const MIN_INTERVAL_MS = 60 * 1000;
const MAX_PER_HOUR = 6;
const MAX_PER_DAY = 10;
const SEND_TIMEOUT_MS = 15 * 1000;
const EMAIL_RE = /^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$/;

const pepper = process.env.OTP_PEPPER
  ? Buffer.from(process.env.OTP_PEPPER)
  : crypto.randomBytes(32); // restart invalidates outstanding codes; acceptable (10 min TTL)
const pending = new Map(); // requestId -> {email, hash, expiresAt, attempts}
const sends = new Map(); // email -> [timestamps]

// Log only a fixed error code — never the email, code, keys or body.
function logAuthError(route, err) {
  const raw = String((err && err.message) || '');
  const code = /^[a-z][a-z0-9_]{0,40}$/.test(raw) ? raw
    : String((err && err.name) || 'error').replace(/[^A-Za-z]/g, '') || 'error';
  console.error(`[auth] ${route} failed: ${code}`);
}

function codeHash(requestId, email, code) {
  return crypto.createHmac('sha256', pepper)
    .update(`${requestId}:${email}:${code}`).digest('hex');
}

function rateLimited(email, now) {
  const list = (sends.get(email) || []).filter(t => now - t < 24 * 3600 * 1000);
  sends.set(email, list);
  if (list.length && now - list[list.length - 1] < MIN_INTERVAL_MS) return true;
  if (list.filter(t => now - t < 3600 * 1000).length >= MAX_PER_HOUR) return true;
  if (list.length >= MAX_PER_DAY) return true;
  return false;
}

// Minimal SMTP client (implicit TLS, AUTH LOGIN) — enough for Gmail
// smtp.gmail.com:465 with an App Password, no extra dependency.
function smtpSend({ host, port, user, pass, from, to, subject, text }) {
  return new Promise((resolve, reject) => {
    const secure = port === 465;
    const sock = secure
      ? tls.connect({ host, port, servername: host })
      : net.connect({ host, port });
    sock.setTimeout(SEND_TIMEOUT_MS, () => { sock.destroy(); reject(new Error('smtp_timeout')); });
    let buf = '';
    const steps = [
      null, // greeting
      `EHLO hamsa\r\n`,
      `AUTH LOGIN\r\n`,
      `${Buffer.from(user).toString('base64')}\r\n`,
      `${Buffer.from(pass).toString('base64')}\r\n`,
      `MAIL FROM:<${from}>\r\n`,
      `RCPT TO:<${to}>\r\n`,
      `DATA\r\n`,
      `From: =?UTF-8?B?${Buffer.from('همسة').toString('base64')}?= <${from}>\r\n` +
      `To: <${to}>\r\nSubject: =?UTF-8?B?${Buffer.from(subject).toString('base64')}?=\r\n` +
      `MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n${text}\r\n.\r\n`,
      `QUIT\r\n`,
    ];
    let i = 0;
    sock.on('data', d => {
      buf += d.toString();
      if (!/\r\n$/.test(buf) || /^\d{3}-/m.test(buf.split('\r\n').slice(-2)[0] || '')) return;
      const code = parseInt(buf.slice(0, 3), 10);
      buf = '';
      if (code >= 400) { sock.destroy(); reject(new Error('smtp_' + code)); return; }
      i++;
      if (i >= steps.length) { sock.end(); resolve(); return; }
      if (steps[i]) sock.write(steps[i]);
    });
    sock.on('error', reject);
  });
}

function mailjetConfigured() {
  return Boolean(process.env.MAILJET_API_KEY && process.env.MAILJET_SECRET_KEY
    && process.env.MAILJET_SENDER_EMAIL);
}

async function sendMailjet(email, subject, text, html) {
  // Multipart (text + matching simple HTML), no tracking. A two-line
  // text-only message with just a code looked like spam and landed in
  // Hamdi's spam folder on 2026-12-26; a fuller, natural transactional
  // message filters better. Root cause remains DMARC alignment: a
  // gmail.com sender cannot be SPF/DKIM-aligned through Mailjet, so
  // the app also tells the user to mark it "not spam" once.
  const key = process.env.MAILJET_API_KEY;
  const secret = process.env.MAILJET_SECRET_KEY;
  const from = process.env.MAILJET_SENDER_EMAIL;
  if (!key || !secret || !from) throw new Error('mail_not_configured');
  let r;
  try {
    r = await fetch('https://api.mailjet.com/v3.1/send', {
    method: 'POST',
    signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Basic ' + Buffer.from(`${key}:${secret}`).toString('base64'),
    },
    body: JSON.stringify({ Messages: [{
      From: { Email: from, Name: 'همسة' },
      To: [{ Email: email }],
      Subject: subject,
      TextPart: text,
      HTMLPart: html,
      CustomID: 'hamsa-otp-' + Date.now(),
      TrackOpens: 'disabled',
      TrackClicks: 'disabled',
      ReplyTo: { Email: from, Name: 'همسة' },
    }] }),
    });
  } catch (e) {
    throw new Error(e && e.name === 'TimeoutError' ? 'mailjet_timeout' : 'mailjet_network');
  }
  const j = await r.json().catch(() => ({}));
  const ok = r.status === 200 && (j.Messages || []).every(m => m.Status === 'success');
  if (!ok) throw new Error('mailjet_' + r.status);
}

async function sendCodeEmail(email, code, sender) {
  const subject = 'رمز الدخول إلى همسة';
  const text = [
    'أهلاً بيك في همسة،',
    '',
    'طلبت رمز دخول لحسابك في تطبيق همسة. رمز الدخول بتاعك هو:',
    '',
    code,
    '',
    'اكتب الرمز ده في شاشة الدخول في التطبيق. الرمز صالح لمدة 10 دقائق بس،',
    'وما تشاركو مع أي زول — فريق همسة ما حيطلبو منك أبداً.',
    '',
    'لو ما طلبت الرمز ده، تجاهل الرسالة دي وحسابك آمن.',
    '',
    'مع تحيات فريق همسة',
  ].join('\n');
  const html = '<div dir="rtl" style="font-family:Arial,sans-serif;font-size:16px;line-height:1.8;color:#222">'
    + '<p>أهلاً بيك في همسة،</p>'
    + '<p>طلبت رمز دخول لحسابك في تطبيق همسة. رمز الدخول بتاعك هو:</p>'
    + `<p style="font-size:32px;font-weight:bold;letter-spacing:6px;text-align:center" dir="ltr">${code}</p>`
    + '<p>اكتب الرمز ده في شاشة الدخول في التطبيق. الرمز صالح لمدة 10 دقائق بس، '
    + 'وما تشاركو مع أي زول — فريق همسة ما حيطلبو منك أبداً.</p>'
    + '<p>لو ما طلبت الرمز ده، تجاهل الرسالة دي وحسابك آمن.</p>'
    + '<p>مع تحيات فريق همسة</p></div>';
  if (sender) { await sender({ to: email, subject, text }); return 'test'; }
  // Mailjet first over HTTPS. When it is configured, never fall back to
  // SMTP: on Render free the SMTP ports are blocked and the attempt only
  // hangs the login screen. A Mailjet failure surfaces fast instead.
  if (mailjetConfigured()) { await sendMailjet(email, subject, text, html); return 'mailjet'; }
  const user = process.env.GMAIL_SENDER_EMAIL;
  const pass = (process.env.GMAIL_APP_PASSWORD || '').replace(/ /g, '');
  if (user && pass) {
    await smtpSend({
      host: process.env.SMTP_HOST || 'smtp.gmail.com',
      port: Number(process.env.SMTP_PORT) || 465,
      user, pass, from: user, to: email, subject, text,
    });
    return 'smtp';
  }
  throw new Error('mail_not_configured');
}

async function firebaseAccessToken() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (!raw) return null;
  const sa = JSON.parse(raw);
  const now = Math.floor(Date.now() / 1000);
  const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  const unsigned = `${b64({ alg: 'RS256', typ: 'JWT' })}.${b64({
    iss: sa.client_email, scope: 'https://www.googleapis.com/auth/identitytoolkit',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 })}`;
  const sig = crypto.sign('RSA-SHA256', Buffer.from(unsigned), sa.private_key)
    .toString('base64url');
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', signal: AbortSignal.timeout(SEND_TIMEOUT_MS), headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: `${unsigned}.${sig}` }),
  });
  const j = await r.json();
  if (!j.access_token) throw new Error('firebase_token_failed');
  return j.access_token;
}

async function mintSignInLink(email) {
  const token = await firebaseAccessToken();
  if (!token) return null;
  const project = process.env.FIREBASE_PROJECT || 'hamsa-hamdi-app';
  const r = await fetch(
    `https://identitytoolkit.googleapis.com/v1/projects/${project}/accounts:sendOobCode`,
    { method: 'POST', signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ requestType: 'EMAIL_SIGNIN', email,
        continueUrl: 'https://hamsa-hamdi.web.app/', canHandleCodeInApp: true,
        returnOobLink: true }) });
  const j = await r.json();
  if (!j.oobLink) throw new Error('oob_failed');
  return j.oobLink;
}

async function requestOtp(email, sender) {
  email = String(email || '').trim().toLowerCase();
  if (!EMAIL_RE.test(email)) return { status: 400, body: { ok: false, error: 'invalid_email' } };
  const now = Date.now();
  // Idempotent re-request: if a code was already sent to this email in
  // the last minute (e.g. the phone timed out on a Render cold start
  // after the email went out), hand back the SAME requestId instead of
  // rate-limiting — the code in the inbox stays usable.
  for (const [id, rec] of pending) {
    if (rec.email !== email) continue;
    if (now > rec.expiresAt) { pending.delete(id); continue; }
    if (now - rec.sentAt < MIN_INTERVAL_MS)
      return { status: 200, body: { ok: true, requestId: id, reused: true } };
    pending.delete(id); // superseded by the new code below
  }
  if (rateLimited(email, now)) return { status: 429, body: { ok: false, error: 'rate_limited' } };
  const requestId = crypto.randomBytes(16).toString('hex');
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  const provider = await sendCodeEmail(email, code, sender);
  console.log(`[auth] request-otp sent via ${provider}`);
  pending.set(requestId, { email, hash: codeHash(requestId, email, code),
    expiresAt: now + TTL_MS, attempts: 0, sentAt: now });
  sends.get(email).push(now);
  return { status: 200, body: { ok: true, requestId } };
}

async function verifyOtp(requestId, code, mint) {
  const rec = pending.get(String(requestId || ''));
  if (!rec) return { status: 404, body: { ok: false, error: 'expired' } };
  if (Date.now() > rec.expiresAt) {
    pending.delete(requestId);
    return { status: 410, body: { ok: false, error: 'expired' } };
  }
  rec.attempts++;
  const given = codeHash(requestId, rec.email, String(code || '').trim());
  const match = crypto.timingSafeEqual(Buffer.from(given), Buffer.from(rec.hash));
  if (!match) {
    if (rec.attempts >= MAX_ATTEMPTS) {
      pending.delete(requestId);
      return { status: 423, body: { ok: false, error: 'locked' } };
    }
    return { status: 401, body: { ok: false, error: 'wrong_code',
      attemptsLeft: MAX_ATTEMPTS - rec.attempts } };
  }
  // Mint BEFORE consuming the code: if completing the login fails
  // (e.g. FIREBASE_SERVICE_ACCOUNT_JSON not set on Render), the same
  // code stays usable instead of the app showing a generic busy error.
  const signInLink = await (mint || mintSignInLink)(rec.email);
  if (!signInLink) return { status: 503, body: { ok: false, error: 'login_not_configured' } };
  pending.delete(requestId);
  return { status: 200, body: { ok: true, email: rec.email, signInLink } };
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let s = '';
    req.on('data', d => { s += d; if (s.length > 8192) req.destroy(); });
    req.on('end', () => { try { resolve(s ? JSON.parse(s) : {}); } catch { reject(new Error('bad_json')); } });
    req.on('error', reject);
  });
}

// Returns true if the request was an /auth/* route.
async function handleAuth(req, res) {
  if (!['/auth/request-otp', '/auth/verify-otp'].includes(req.url)) return false;
  const cors = {
    'Access-Control-Allow-Origin': 'https://hamsa-hamdi.web.app',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };
  if (req.method === 'OPTIONS') { res.writeHead(204, cors); res.end(); return true; }
  if (req.method !== 'POST') return false;
  const reply = (status, body) => {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...cors });
    res.end(JSON.stringify(body));
  };
  try {
    const body = await readJson(req);
    const r = req.url === '/auth/request-otp'
      ? await requestOtp(body.email)
      : await verifyOtp(body.requestId, body.code);
    reply(r.status, r.body);
  } catch (e) {
    logAuthError(req.url.replace('/auth/', ''), e);
    const known = ['mail_not_configured', 'oob_failed', 'firebase_token_failed', 'login_not_configured'].includes(e.message);
    reply(known ? 503 : 502, { ok: false, error: known ? e.message : 'send_failed' });
  }
  return true;
}

module.exports = { handleAuth, requestOtp, verifyOtp, _pending: pending, _sends: sends };
