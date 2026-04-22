import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import crypto from 'node:crypto';
import { readDb, writeDb } from './store.js';

const app = express();

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '0.0.0.0';
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'http://localhost:5500';
const SESSION_COOKIE_NAME = process.env.SESSION_COOKIE_NAME || 'fk_session';
const SESSION_TTL_DAYS = Number(process.env.SESSION_TTL_DAYS || 30);
const STATE_MAX_BYTES = Number(process.env.STATE_MAX_BYTES || 512 * 1024);
const isProd = (process.env.NODE_ENV || '').toLowerCase() === 'production';

app.disable('x-powered-by');
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' }
}));
app.use(cors({
  origin: FRONTEND_ORIGIN,
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'X-Requested-With']
}));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

const globalLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 180,
  standardHeaders: true,
  legacyHeaders: false
});
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many auth requests, try again later.' }
});

app.use('/api', globalLimiter);

function nowIso() {
  return new Date().toISOString();
}
function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}
function randomToken() {
  return crypto.randomBytes(48).toString('base64url');
}
function hashPassword(password, saltHex) {
  return crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), 64).toString('hex');
}
function verifyPassword(password, saltHex, expected) {
  const actual = hashPassword(password, saltHex);
  const a = Buffer.from(actual, 'hex');
  const b = Buffer.from(expected, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
function sanitizeUser(user) {
  return { id: user.id, name: user.name, email: user.email, bio: user.bio || '' };
}
function cookieOptions() {
  return {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    path: '/',
    maxAge: SESSION_TTL_DAYS * 24 * 60 * 60 * 1000
  };
}

function cleanupExpired(data) {
  const now = Date.now();
  data.sessions = data.sessions.filter(s => new Date(s.expiresAt).getTime() > now);
}

async function createSession(res, data, userId, req) {
  const rawToken = randomToken();
  const tokenHash = sha256(rawToken);
  const expiresAt = new Date(Date.now() + SESSION_TTL_DAYS * 24 * 60 * 60 * 1000).toISOString();
  data.sessions.push({
    id: crypto.randomUUID(),
    userId,
    tokenHash,
    createdAt: nowIso(),
    lastSeenAt: nowIso(),
    expiresAt,
    userAgent: String(req.headers['user-agent'] || '').slice(0, 300),
    ip: String(req.ip || '').slice(0, 90)
  });
  res.cookie(SESSION_COOKIE_NAME, rawToken, cookieOptions());
}

async function authRequired(req, res, next) {
  const token = req.cookies?.[SESSION_COOKIE_NAME];
  if (!token) return res.status(401).json({ error: 'Not authenticated' });

  const data = await readDb();
  cleanupExpired(data);
  const tokenHash = sha256(token);
  const session = data.sessions.find(s => s.tokenHash === tokenHash);
  if (!session) {
    await writeDb();
    return res.status(401).json({ error: 'Session invalid' });
  }
  const user = data.users.find(u => u.id === session.userId);
  if (!user) {
    data.sessions = data.sessions.filter(s => s.tokenHash !== tokenHash);
    await writeDb();
    return res.status(401).json({ error: 'User not found' });
  }

  session.lastSeenAt = nowIso();
  await writeDb();
  req.user = user;
  req.session = session;
  next();
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'focuskit-backend', now: nowIso() });
});

app.post('/api/auth/register', authLimiter, async (req, res) => {
  const { name, email, password, bio } = req.body || {};
  const safeName = String(name || '').trim();
  const safeEmail = String(email || '').trim().toLowerCase();
  const safePassword = String(password || '');
  const safeBio = String(bio || '').trim().slice(0, 500);

  if (!safeName || safeName.length < 2) {
    return res.status(400).json({ error: 'Name must have at least 2 characters.' });
  }
  if (!safeEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(safeEmail)) {
    return res.status(400).json({ error: 'Invalid email.' });
  }
  if (safePassword.length < 10) {
    return res.status(400).json({ error: 'Password must have at least 10 characters.' });
  }

  const data = await readDb();
  cleanupExpired(data);
  if (data.users.some(u => u.email === safeEmail)) {
    await writeDb();
    return res.status(409).json({ error: 'Email already in use.' });
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const passHash = hashPassword(safePassword, salt);
  const user = {
    id: crypto.randomUUID(),
    name: safeName.slice(0, 80),
    email: safeEmail,
    bio: safeBio,
    salt,
    passHash,
    createdAt: nowIso()
  };
  data.users.push(user);
  await createSession(res, data, user.id, req);
  await writeDb();

  return res.status(201).json({ user: sanitizeUser(user) });
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  const { email, password } = req.body || {};
  const safeEmail = String(email || '').trim().toLowerCase();
  const safePassword = String(password || '');

  const data = await readDb();
  cleanupExpired(data);
  const user = data.users.find(u => u.email === safeEmail);
  if (!user || !verifyPassword(safePassword, user.salt, user.passHash)) {
    await writeDb();
    return res.status(401).json({ error: 'Invalid credentials.' });
  }

  await createSession(res, data, user.id, req);
  await writeDb();
  return res.json({ user: sanitizeUser(user) });
});

app.post('/api/auth/logout', async (req, res) => {
  const token = req.cookies?.[SESSION_COOKIE_NAME];
  if (token) {
    const data = await readDb();
    const tokenHash = sha256(token);
    data.sessions = data.sessions.filter(s => s.tokenHash !== tokenHash);
    await writeDb();
  }
  res.clearCookie(SESSION_COOKIE_NAME, { ...cookieOptions(), maxAge: 0 });
  res.json({ ok: true });
});

app.get('/api/auth/me', authRequired, async (req, res) => {
  return res.json({ user: sanitizeUser(req.user) });
});

app.put('/api/auth/profile', authRequired, async (req, res) => {
  const { name, bio } = req.body || {};
  const data = await readDb();
  const user = data.users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });

  if (name !== undefined) {
    const safeName = String(name).trim();
    if (safeName.length < 2) return res.status(400).json({ error: 'Name too short.' });
    user.name = safeName.slice(0, 80);
  }
  if (bio !== undefined) {
    user.bio = String(bio).trim().slice(0, 500);
  }
  await writeDb();
  res.json({ user: sanitizeUser(user) });
});

app.get('/api/state', authRequired, async (req, res) => {
  const data = await readDb();
  const row = data.states.find(s => s.userId === req.user.id);
  res.json({
    state: row?.state || null,
    updatedAt: row?.updatedAt || null
  });
});

app.put('/api/state', authRequired, async (req, res) => {
  const payload = req.body?.state;
  if (payload === undefined) {
    return res.status(400).json({ error: 'Missing state payload.' });
  }

  const encoded = Buffer.from(JSON.stringify(payload), 'utf8');
  if (encoded.byteLength > STATE_MAX_BYTES) {
    return res.status(413).json({ error: 'State payload too large.' });
  }

  const data = await readDb();
  const idx = data.states.findIndex(s => s.userId === req.user.id);
  const row = { userId: req.user.id, state: payload, updatedAt: nowIso() };
  if (idx >= 0) data.states[idx] = row;
  else data.states.push(row);
  await writeDb();
  res.json({ ok: true, updatedAt: row.updatedAt });
});

app.use((_req, res) => {
  res.status(404).json({ error: 'Not found' });
});

app.use((err, _req, res, _next) => {
  console.error('[focuskit-backend] error', err);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, HOST, () => {
  console.log(`[focuskit-backend] running on http://${HOST}:${PORT}`);
  console.log(`[focuskit-backend] frontend origin: ${FRONTEND_ORIGIN}`);
});
