const crypto = require('node:crypto');
const db = require('./db');

const COOKIE_NAME = 'ltb_session';
const SESSION_DAYS = 7;

function getSecret() {
  return process.env.SESSION_SECRET || 'la-team-boss-internal-secret-key-2026';
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, originalHex] = storedHash.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64);
  const original = Buffer.from(originalHex, 'hex');
  if (derived.length !== original.length) return false;
  return crypto.timingSafeEqual(derived, original);
}

function signToken(sessionId) {
  const hmac = crypto.createHmac('sha256', getSecret()).update(sessionId).digest('hex');
  return `${sessionId}.${hmac}`;
}

function verifySignedToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [sessionId, sig] = token.split('.');
  if (!sessionId || !sig) return null;
  const expected = crypto.createHmac('sha256', getSecret()).update(sessionId).digest('hex');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  return sessionId;
}

async function createSession(userId) {
  const sessionId = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000);
  await db.query(
    'INSERT INTO sessions (id, user_id, expires_at) VALUES ($1, $2, $3)',
    [sessionId, userId, expiresAt.toISOString()]
  );
  return {
    token: signToken(sessionId),
    expiresAt,
  };
}

async function deleteSession(token) {
  const sessionId = verifySignedToken(token);
  if (!sessionId) return;
  await db.query('DELETE FROM sessions WHERE id = $1', [sessionId]);
}

async function getUserFromRequest(req) {
  const rawToken = req.cookies?.[COOKIE_NAME];
  const sessionId = verifySignedToken(rawToken);
  if (!sessionId) return null;

  const { rows } = await db.query(
    `SELECT u.id, u.slot_number, u.username, u.display_name, u.role, u.is_active, s.expires_at
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.id = $1`,
    [sessionId]
  );

  if (!rows.length) return null;
  const user = rows[0];
  if (!user.is_active || new Date(user.expires_at) < new Date()) {
    await db.query('DELETE FROM sessions WHERE id = $1', [sessionId]);
    return null;
  }

  return {
    id: user.id,
    slotNumber: user.slot_number,
    username: user.username,
    displayName: user.display_name,
    role: user.role,
  };
}

async function requireAuth(req, res, next) {
  try {
    const user = await getUserFromRequest(req);
    if (!user) {
      return res.status(401).json({ error: 'يجب تسجيل الدخول أولاً للوصول إلى لوحة التحكم.' });
    }
    req.user = user;
    next();
  } catch (err) {
    next(err);
  }
}

function requireOwner(req, res, next) {
  if (!req.user || req.user.role !== 'owner') {
    return res.status(403).json({ error: 'هذه الصلاحية مخصصة للقائد الرئيسي فقط.' });
  }
  next();
}

async function logActivity(txOrDb, user, actionType, entityType, entityId, details) {
  const executor = txOrDb || db;
  await executor.query(
    `INSERT INTO activity_logs (user_id, moderator_name, action_type, entity_type, entity_id, details)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [user?.id || null, user?.displayName || 'النظام', actionType, entityType, entityId ? String(entityId) : null, details]
  );
}

module.exports = {
  COOKIE_NAME,
  SESSION_DAYS,
  hashPassword,
  verifyPassword,
  createSession,
  deleteSession,
  getUserFromRequest,
  requireAuth,
  requireOwner,
  logActivity,
};
