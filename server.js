require('dotenv').config();
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const ExcelJS = require('exceljs');

const db = require('./db');
const {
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
} = require('./auth');
const { ensureSeedData } = require('./seed');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const UPLOADS_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// SSE clients for real-time moderator synchronization
const sseClients = new Set();

function broadcastUpdate(type, payload = {}) {
  const data = JSON.stringify({ type, payload, timestamp: new Date().toISOString() });
  for (const client of sseClients) {
    try {
      client.write(`event: update\ndata: ${data}\n\n`);
    } catch {
      sseClients.delete(client);
    }
  }
}

function toIsoDate(val) {
  if (!val) return null;
  if (typeof val === 'string') return val.slice(0, 10);
  if (val instanceof Date) return val.toISOString().slice(0, 10);
  return String(val).slice(0, 10);
}

function parsePositiveInt(val, fallback = 0) {
  const n = Number(val);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return Math.floor(n);
}

function saveBase64Avatar(dataUrl) {
  if (!dataUrl || typeof dataUrl !== 'string') return null;
  if (dataUrl.startsWith('/uploads/')) return dataUrl;
  const match = dataUrl.match(/^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$/i);
  if (!match) {
    throw new Error('صيغة الصورة غير مدعومة. يرجى استخدام PNG أو JPG أو WEBP.');
  }
  const ext = match[1].toLowerCase() === 'jpeg' ? 'jpg' : match[1].toLowerCase();
  const buffer = Buffer.from(match[2], 'base64');
  if (buffer.length > 2 * 1024 * 1024) {
    throw new Error('حجم الصورة يتجاوز الحد المسموح (2 ميجابايت).');
  }
  const filename = `avatar_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.${ext}`;
  fs.writeFileSync(path.join(UPLOADS_DIR, filename), buffer);
  return `/uploads/${filename}`;
}

async function getActiveWeek(executor = db) {
  const res = await executor.query(
    'SELECT id, week_number, title, start_date, end_date, is_active FROM weeks WHERE is_active = TRUE ORDER BY week_number DESC LIMIT 1'
  );
  if (res.rows.length > 0) return res.rows[0];
  const maxRes = await executor.query('SELECT COALESCE(MAX(week_number), 0)::int AS max_num FROM weeks');
  const nextNum = maxRes.rows[0].max_num + 1;
  const created = await executor.query(
    `INSERT INTO weeks (week_number, title, start_date, is_active)
     VALUES ($1, $2, CURRENT_DATE, TRUE)
     RETURNING id, week_number, title, start_date, end_date, is_active`,
    [nextNum, `الأسبوع ${nextNum}`]
  );
  return created.rows[0];
}

app.use(express.json({ limit: '4mb' }));
app.use(cookieParser());

// Static files & vendor Chart.js
app.use('/uploads', express.static(UPLOADS_DIR));
app.get('/vendor/chart.umd.min.js', (req, res) => {
  res.sendFile(path.join(__dirname, 'node_modules', 'chart.js', 'dist', 'chart.umd.min.js'));
});
app.use(express.static(path.join(__dirname, 'public')));

// ==================== AUTH ROUTES ====================

app.get('/api/auth/me', async (req, res, next) => {
  try {
    const user = await getUserFromRequest(req);
    res.json({
      authenticated: Boolean(user),
      user,
      dbMode: db.getDbMode(),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    if (!username || !password) {
      return res.status(400).json({ error: 'يرجى إدخال اسم المستخدم وكلمة المرور.' });
    }

    const { rows } = await db.query(
      'SELECT id, slot_number, username, display_name, role, password_hash, is_active FROM users WHERE LOWER(username) = LOWER($1)',
      [username]
    );

    if (!rows.length || !verifyPassword(password, rows[0].password_hash)) {
      return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة.' });
    }

    const userRow = rows[0];
    if (!userRow.is_active) {
      return res.status(403).json({ error: 'تم تعطيل هذا الحساب من قبل القائد الرئيسي.' });
    }

    const { token, expiresAt } = await createSession(userRow.id);
    await db.query('UPDATE users SET last_login_at = NOW() WHERE id = $1', [userRow.id]);

    const userObj = {
      id: userRow.id,
      slotNumber: userRow.slot_number,
      username: userRow.username,
      displayName: userRow.display_name,
      role: userRow.role,
    };

    await logActivity(db, userObj, 'تسجيل دخول', 'auth', userRow.id, `تسجيل دخول ${userRow.display_name} إلى لوحة التحكم`);

    res.cookie(COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: 'lax',
      expires: expiresAt,
      path: '/',
    });

    res.json({ user: userObj });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/logout', async (req, res, next) => {
  try {
    const user = await getUserFromRequest(req);
    if (user) {
      await logActivity(db, user, 'تسجيل خروج', 'auth', user.id, `تسجيل خروج ${user.displayName}`);
    }
    await deleteSession(req.cookies?.[COOKIE_NAME]);
    res.clearCookie(COOKIE_NAME, { path: '/' });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.put('/api/auth/password', requireAuth, async (req, res, next) => {
  try {
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');
    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'كلمة المرور الجديدة يجب أن تتكون من 6 أحرف على الأقل.' });
    }

    const { rows } = await db.query('SELECT password_hash FROM users WHERE id = $1', [req.user.id]);
    if (!rows.length || !verifyPassword(currentPassword, rows[0].password_hash)) {
      return res.status(400).json({ error: 'كلمة المرور الحالية غير صحيحة.' });
    }

    await db.query('UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2', [
      hashPassword(newPassword),
      req.user.id,
    ]);
    await logActivity(db, req.user, 'تغيير كلمة المرور', 'auth', req.user.id, `قام ${req.user.displayName} بتحديث كلمة مروره`);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ==================== REAL-TIME SSE ====================

app.get('/api/events', requireAuth, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();
  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, user: req.user.displayName })}\n\n`);
  sseClients.add(res);

  const keepAlive = setInterval(() => {
    try {
      res.write(': ping\n\n');
    } catch {
      clearInterval(keepAlive);
      sseClients.delete(res);
    }
  }, 25000);

  req.on('close', () => {
    clearInterval(keepAlive);
    sseClients.delete(res);
  });
});

// ==================== OWNER: 5 MODERATORS MANAGEMENT ====================

app.get('/api/moderators', requireAuth, requireOwner, async (req, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT u.id, u.slot_number, u.username, u.display_name, u.role, u.is_active, u.last_login_at, u.created_at,
             (SELECT COUNT(*)::int FROM activity_logs a WHERE a.user_id = u.id) AS actions_count
      FROM users u
      ORDER BY u.slot_number ASC
    `);
    res.json({
      moderators: rows.filter((r) => r.role === 'moderator'),
      owner: rows.find((r) => r.role === 'owner') || null,
    });
  } catch (err) {
    next(err);
  }
});

app.put('/api/moderators/:id', requireAuth, requireOwner, async (req, res, next) => {
  try {
    const targetId = Number(req.params.id);
    const displayName = String(req.body?.displayName || '').trim();
    const username = String(req.body?.username || '').trim();
    const isActive = req.body?.isActive !== undefined ? Boolean(req.body.isActive) : true;
    const newPassword = req.body?.password ? String(req.body.password) : '';

    if (!displayName || !username) {
      return res.status(400).json({ error: 'يرجى إدخال اسم العرض واسم المستخدم.' });
    }
    if (!/^[A-Za-z0-9_.-]{3,30}$/.test(username)) {
      return res.status(400).json({ error: 'اسم المستخدم يجب أن يكون بين 3 و 30 حرفاً (أحرف وأرقام و _ . -).' });
    }
    if (newPassword && newPassword.length < 6) {
      return res.status(400).json({ error: 'كلمة المرور يجب أن تكون 6 أحرف على الأقل.' });
    }

    const targetRes = await db.query('SELECT id, role, slot_number, username, display_name FROM users WHERE id = $1', [targetId]);
    if (!targetRes.rows.length) {
      return res.status(404).json({ error: 'الحساب غير موجود.' });
    }

    const dupRes = await db.query('SELECT id FROM users WHERE LOWER(username) = LOWER($1) AND id <> $2', [username, targetId]);
    if (dupRes.rows.length) {
      return res.status(409).json({ error: 'اسم المستخدم مستخدم من قبل حساب آخر.' });
    }

    if (targetRes.rows[0].role === 'owner' && !isActive) {
      return res.status(400).json({ error: 'لا يمكن تعطيل حساب القائد الرئيسي.' });
    }

    await db.transaction(async (tx) => {
      if (newPassword) {
        await tx.query(
          `UPDATE users
           SET display_name = $1, username = $2, is_active = $3, password_hash = $4, updated_at = NOW()
           WHERE id = $5`,
          [displayName, username, isActive, hashPassword(newPassword), targetId]
        );
      } else {
        await tx.query(
          `UPDATE users
           SET display_name = $1, username = $2, is_active = $3, updated_at = NOW()
           WHERE id = $4`,
          [displayName, username, isActive, targetId]
        );
      }

      if (!isActive) {
        await tx.query('DELETE FROM sessions WHERE user_id = $1', [targetId]);
      }

      await logActivity(
        tx,
        req.user,
        'تحديث حساب مشرف',
        'moderator',
        targetId,
        `تحديث بيانات المشرف ${displayName} (${username})${newPassword ? ' + تغيير كلمة المرور' : ''}`
      );
    });

    broadcastUpdate('moderators');
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ==================== DASHBOARD ====================

app.get('/api/dashboard', requireAuth, async (req, res, next) => {
  try {
    const activeWeek = await getActiveWeek();

    const membersStats = await db.query(`
      SELECT
        COUNT(*)::int AS total_members,
        COUNT(*) FILTER (WHERE status = 'active')::int AS active_members,
        COUNT(*) FILTER (WHERE status = 'inactive')::int AS inactive_members
      FROM members
    `);

    const diamondsStats = await db.query(`
      SELECT
        COALESCE(SUM(diamonds) FILTER (WHERE status = 'completed'), 0)::bigint AS total_diamonds,
        COALESCE(SUM(diamonds) FILTER (WHERE status = 'completed' AND charge_date >= CURRENT_DATE - INTERVAL '7 days'), 0)::bigint AS weekly_diamonds,
        COALESCE(SUM(diamonds) FILTER (WHERE status = 'completed' AND DATE_TRUNC('month', charge_date) = DATE_TRUNC('month', CURRENT_DATE)), 0)::bigint AS monthly_diamonds,
        COUNT(*) FILTER (WHERE status = 'pending')::int AS pending_count,
        COALESCE(SUM(diamonds) FILTER (WHERE status = 'pending'), 0)::bigint AS pending_diamonds
      FROM diamond_charges
    `);

    const weeklyAgg = await db.query(
      `SELECT
         COALESCE(SUM(glory), 0)::bigint AS total_weekly_glory,
         COALESCE(SUM(activity_score), 0)::bigint AS total_weekly_activity,
         COALESCE(SUM(contribution), 0)::bigint AS total_weekly_contribution
       FROM weekly_stats
       WHERE week_id = $1`,
      [activeWeek.id]
    );

    const warAgg = await db.query(
      `SELECT
         COALESCE(SUM(points), 0)::bigint AS total_weekly_war_points,
         COUNT(DISTINCT round_number)::int AS completed_rounds,
         COUNT(*)::int AS entries_count
       FROM guild_war_rounds
       WHERE week_id = $1`,
      [activeWeek.id]
    );

    const warRoundsRaw = await db.query(
      `SELECT round_number, COALESCE(SUM(points), 0)::int AS total_points, COUNT(*)::int AS participants
       FROM guild_war_rounds
       WHERE week_id = $1
       GROUP BY round_number
       ORDER BY round_number ASC`,
      [activeWeek.id]
    );

    const roundMap = new Map(warRoundsRaw.rows.map((r) => [r.round_number, r]));
    const warProgress = [];
    for (let r = 1; r <= 12; r++) {
      const item = roundMap.get(r);
      warProgress.push({
        roundNumber: r,
        label: `جولة ${r}`,
        totalPoints: item ? item.total_points : 0,
        participants: item ? item.participants : 0,
      });
    }

    const gloryTop = await db.query(
      `SELECT m.id, m.player_name, m.uid, COALESCE(ws.glory, 0)::int AS glory, COALESCE(ws.activity_score, 0)::int AS activity_score
       FROM members m
       LEFT JOIN weekly_stats ws ON ws.member_id = m.id AND ws.week_id = $1
       WHERE m.status = 'active'
       ORDER BY glory DESC, activity_score DESC
       LIMIT 8`,
      [activeWeek.id]
    );

    const warTop = await db.query(
      `SELECT m.id, m.player_name, m.uid, COALESCE(SUM(g.points), 0)::int AS war_points, COUNT(g.id)::int AS rounds_played
       FROM members m
       JOIN guild_war_rounds g ON g.member_id = m.id AND g.week_id = $1
       GROUP BY m.id, m.player_name, m.uid
       ORDER BY war_points DESC
       LIMIT 5`,
      [activeWeek.id]
    );

    const diamondByDay = await db.query(`
      SELECT TO_CHAR(charge_date, 'YYYY-MM-DD') AS day,
             COALESCE(SUM(diamonds) FILTER (WHERE status = 'completed'), 0)::int AS completed_diamonds,
             COALESCE(SUM(diamonds) FILTER (WHERE status = 'pending'), 0)::int AS pending_diamonds
      FROM diamond_charges
      GROUP BY charge_date
      ORDER BY charge_date DESC
      LIMIT 10
    `);

    const recentLogs = await db.query(`
      SELECT id, moderator_name, action_type, entity_type, details, created_at
      FROM activity_logs
      ORDER BY created_at DESC
      LIMIT 8
    `);

    const totalWeeklyWarPoints = Number(warAgg.rows[0].total_weekly_war_points || 0);
    const completedRounds = Number(warAgg.rows[0].completed_rounds || 0);

    res.json({
      activeWeek: {
        ...activeWeek,
        start_date: toIsoDate(activeWeek.start_date),
        end_date: toIsoDate(activeWeek.end_date),
      },
      kpis: {
        totalMembers: membersStats.rows[0].total_members,
        activeMembers: membersStats.rows[0].active_members,
        inactiveMembers: membersStats.rows[0].inactive_members,
        totalDiamondsCharged: Number(diamondsStats.rows[0].total_diamonds || 0),
        weeklyDiamondsCharged: Number(diamondsStats.rows[0].weekly_diamonds || 0),
        monthlyDiamondsCharged: Number(diamondsStats.rows[0].monthly_diamonds || 0),
        pendingDiamondsCount: diamondsStats.rows[0].pending_count,
        pendingDiamonds: Number(diamondsStats.rows[0].pending_diamonds || 0),
        totalWeeklyGlory: Number(weeklyAgg.rows[0].total_weekly_glory || 0),
        totalWeeklyActivity: Number(weeklyAgg.rows[0].total_weekly_activity || 0),
        totalWeeklyWarPoints,
        completedWarRounds: completedRounds,
        avgWarPointsPerRound: completedRounds > 0 ? Math.round(totalWeeklyWarPoints / completedRounds) : 0,
        topWarMember: warTop.rows[0] || null,
      },
      charts: {
        warProgress,
        gloryRankings: gloryTop.rows,
        diamondSeries: diamondByDay.rows.reverse(),
        memberActivity: gloryTop.rows,
      },
      recentLogs: recentLogs.rows,
    });
  } catch (err) {
    next(err);
  }
});

// ==================== MEMBERS MANAGEMENT ====================

app.get('/api/members', requireAuth, async (req, res, next) => {
  try {
    const activeWeek = await getActiveWeek();
    const search = String(req.query.search || '').trim().toLowerCase();
    const statusFilter = String(req.query.status || 'all');
    const sortBy = String(req.query.sort || 'war');

    const { rows } = await db.query(
      `SELECT
         m.id, m.player_name, m.uid, m.avatar_url, m.joined_at, m.status, m.notes, m.created_at,
         COALESCE(d.total_diamonds, 0)::bigint AS total_diamonds,
         COALESCE(ws_all.total_glory, 0)::bigint AS total_glory,
         COALESCE(ws_cur.glory, 0)::int AS weekly_glory,
         COALESCE(ws_cur.activity_score, 0)::int AS weekly_activity,
         COALESCE(ws_cur.contribution, 0)::int AS weekly_contribution,
         COALESCE(gw_cur.weekly_war_points, 0)::int AS weekly_war_points,
         COALESCE(gw_cur.weekly_war_rounds, 0)::int AS weekly_war_rounds,
         COALESCE(gw_all.total_war_points, 0)::bigint AS total_war_points,
         COALESCE(gw_all.completed_war_rounds, 0)::int AS completed_war_rounds
       FROM members m
       LEFT JOIN (
         SELECT member_id, SUM(diamonds) AS total_diamonds
         FROM diamond_charges
         WHERE status = 'completed' AND member_id IS NOT NULL
         GROUP BY member_id
       ) d ON d.member_id = m.id
       LEFT JOIN (
         SELECT member_id, SUM(glory) AS total_glory
         FROM weekly_stats
         GROUP BY member_id
       ) ws_all ON ws_all.member_id = m.id
       LEFT JOIN weekly_stats ws_cur ON ws_cur.member_id = m.id AND ws_cur.week_id = $1
       LEFT JOIN (
         SELECT member_id, SUM(points) AS weekly_war_points, COUNT(DISTINCT round_number) AS weekly_war_rounds
         FROM guild_war_rounds
         WHERE week_id = $1
         GROUP BY member_id
       ) gw_cur ON gw_cur.member_id = m.id
       LEFT JOIN (
         SELECT member_id, SUM(points) AS total_war_points, COUNT(*) AS completed_war_rounds
         FROM guild_war_rounds
         GROUP BY member_id
       ) gw_all ON gw_all.member_id = m.id`,
      [activeWeek.id]
    );

    let filtered = rows.map((r) => ({
      ...r,
      joined_at: toIsoDate(r.joined_at),
      total_diamonds: Number(r.total_diamonds || 0),
      total_glory: Number(r.total_glory || 0),
      total_war_points: Number(r.total_war_points || 0),
    }));

    if (statusFilter === 'active' || statusFilter === 'inactive') {
      filtered = filtered.filter((m) => m.status === statusFilter);
    }

    if (search) {
      filtered = filtered.filter(
        (m) => m.player_name.toLowerCase().includes(search) || m.uid.toLowerCase().includes(search)
      );
    }

    filtered.sort((a, b) => {
      switch (sortBy) {
        case 'activity':
          return b.weekly_activity - a.weekly_activity;
        case 'glory':
          return b.total_glory - a.total_glory;
        case 'diamonds':
          return b.total_diamonds - a.total_diamonds;
        case 'name':
          return a.player_name.localeCompare(b.player_name, 'ar');
        case 'war':
        default:
          return b.weekly_war_points - a.weekly_war_points || b.total_war_points - a.total_war_points;
      }
    });

    res.json({ members: filtered, activeWeekId: activeWeek.id });
  } catch (err) {
    next(err);
  }
});

app.get('/api/members/:id/history', requireAuth, async (req, res, next) => {
  try {
    const memberId = Number(req.params.id);
    const memberRes = await db.query('SELECT * FROM members WHERE id = $1', [memberId]);
    if (!memberRes.rows.length) {
      return res.status(404).json({ error: 'العضو غير موجود.' });
    }
    const member = { ...memberRes.rows[0], joined_at: toIsoDate(memberRes.rows[0].joined_at) };

    const weeklyRes = await db.query(
      `SELECT ws.*, w.week_number, w.title AS week_title, w.start_date, w.end_date, w.is_active
       FROM weekly_stats ws
       JOIN weeks w ON w.id = ws.week_id
       WHERE ws.member_id = $1
       ORDER BY w.week_number DESC`,
      [memberId]
    );

    const warRes = await db.query(
      `SELECT g.*, w.week_number, w.title AS week_title, u.display_name AS moderator_name
       FROM guild_war_rounds g
       JOIN weeks w ON w.id = g.week_id
       LEFT JOIN users u ON u.id = g.recorded_by
       WHERE g.member_id = $1
       ORDER BY w.week_number DESC, g.round_number DESC`,
      [memberId]
    );

    const diamondRes = await db.query(
      `SELECT dc.*, u.display_name AS moderator_name
       FROM diamond_charges dc
       LEFT JOIN users u ON u.id = dc.recorded_by
       WHERE dc.member_id = $1
       ORDER BY dc.charge_date DESC, dc.id DESC`,
      [memberId]
    );

    res.json({
      member,
      weeklyStats: weeklyRes.rows.map((r) => ({
        ...r,
        start_date: toIsoDate(r.start_date),
        end_date: toIsoDate(r.end_date),
      })),
      guildWarRounds: warRes.rows.map((r) => ({
        ...r,
        round_date: toIsoDate(r.round_date),
      })),
      diamondCharges: diamondRes.rows.map((r) => ({
        ...r,
        charge_date: toIsoDate(r.charge_date),
      })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/members', requireAuth, async (req, res, next) => {
  try {
    const playerName = String(req.body?.playerName || '').trim();
    const uid = String(req.body?.uid || '').trim();
    const joinedAt = toIsoDate(req.body?.joinedAt) || new Date().toISOString().slice(0, 10);
    const status = req.body?.status === 'inactive' ? 'inactive' : 'active';
    const notes = String(req.body?.notes || '').trim();
    const avatarUrl = saveBase64Avatar(req.body?.avatarDataUrl);

    if (!playerName || playerName.length < 2) {
      return res.status(400).json({ error: 'يرجى إدخال اسم اللاعب في فري فاير.' });
    }
    if (!uid || !/^[A-Za-z0-9_-]{4,24}$/.test(uid)) {
      return res.status(400).json({ error: 'يرجى إدخال معرّف لاعب صحيح (4 إلى 24 خانة).' });
    }

    const dup = await db.query('SELECT id, player_name FROM members WHERE uid = $1', [uid]);
    if (dup.rows.length) {
      return res.status(409).json({ error: `معرّف اللاعب مسجل مسبقاً باسم: ${dup.rows[0].player_name}` });
    }

    const created = await db.transaction(async (tx) => {
      const insertRes = await tx.query(
        `INSERT INTO members (player_name, uid, avatar_url, joined_at, status, notes, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING *`,
        [playerName, uid, avatarUrl, joinedAt, status, notes, req.user.id]
      );
      const row = insertRes.rows[0];
      await logActivity(tx, req.user, 'إضافة عضو', 'member', row.id, `إضافة اللاعب ${playerName} (${uid})`);
      return row;
    });

    broadcastUpdate('members');
    res.status(201).json({ member: { ...created, joined_at: toIsoDate(created.joined_at) } });
  } catch (err) {
    if (err.message?.includes('الصورة')) {
      return res.status(400).json({ error: err.message });
    }
    next(err);
  }
});

app.put('/api/members/:id', requireAuth, async (req, res, next) => {
  try {
    const memberId = Number(req.params.id);
    const existingRes = await db.query('SELECT * FROM members WHERE id = $1', [memberId]);
    if (!existingRes.rows.length) {
      return res.status(404).json({ error: 'العضو غير موجود.' });
    }
    const existing = existingRes.rows[0];

    const playerName = String(req.body?.playerName || '').trim();
    const uid = String(req.body?.uid || '').trim();
    const joinedAt = toIsoDate(req.body?.joinedAt) || toIsoDate(existing.joined_at);
    const status = req.body?.status === 'inactive' ? 'inactive' : 'active';
    const notes = String(req.body?.notes || '').trim();

    if (!playerName || playerName.length < 2) {
      return res.status(400).json({ error: 'يرجى إدخال اسم اللاعب.' });
    }
    if (!uid || !/^[A-Za-z0-9_-]{4,24}$/.test(uid)) {
      return res.status(400).json({ error: 'معرّف اللاعب غير صالح.' });
    }

    const dup = await db.query('SELECT id FROM members WHERE uid = $1 AND id <> $2', [uid, memberId]);
    if (dup.rows.length) {
      return res.status(409).json({ error: 'يوجد عضو آخر مسجل بنفس معرّف اللاعب.' });
    }

    let avatarUrl = existing.avatar_url;
    if (req.body?.removeAvatar) {
      avatarUrl = null;
    } else if (req.body?.avatarDataUrl) {
      avatarUrl = saveBase64Avatar(req.body.avatarDataUrl);
    }

    const updated = await db.transaction(async (tx) => {
      const updRes = await tx.query(
        `UPDATE members
         SET player_name = $1, uid = $2, avatar_url = $3, joined_at = $4, status = $5, notes = $6, updated_at = NOW()
         WHERE id = $7
         RETURNING *`,
        [playerName, uid, avatarUrl, joinedAt, status, notes, memberId]
      );
      await logActivity(tx, req.user, 'تعديل عضو', 'member', memberId, `تعديل بيانات اللاعب ${playerName} (${uid}) — الحالة: ${status === 'active' ? 'نشط' : 'غير نشط'}`);
      return updRes.rows[0];
    });

    broadcastUpdate('members');
    res.json({ member: { ...updated, joined_at: toIsoDate(updated.joined_at) } });
  } catch (err) {
    if (err.message?.includes('الصورة')) {
      return res.status(400).json({ error: err.message });
    }
    next(err);
  }
});

app.delete('/api/members/:id', requireAuth, async (req, res, next) => {
  try {
    const memberId = Number(req.params.id);
    const existingRes = await db.query('SELECT id, player_name, uid FROM members WHERE id = $1', [memberId]);
    if (!existingRes.rows.length) {
      return res.status(404).json({ error: 'العضو غير موجود.' });
    }
    const target = existingRes.rows[0];

    await db.transaction(async (tx) => {
      await tx.query('DELETE FROM members WHERE id = $1', [memberId]);
      await logActivity(tx, req.user, 'حذف عضو', 'member', memberId, `حذف العضو ${target.player_name} (${target.uid})`);
    });

    broadcastUpdate('members');
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ==================== WEEKLY GUILD WAR (12 ROUNDS) ====================

app.get('/api/guild-war', requireAuth, async (req, res, next) => {
  try {
    const activeWeek = await getActiveWeek();
    const weekId = req.query.weekId ? Number(req.query.weekId) : activeWeek.id;

    const weekRes = await db.query('SELECT * FROM weeks WHERE id = $1', [weekId]);
    if (!weekRes.rows.length) {
      return res.status(404).json({ error: 'الأسبوع المطلوب غير موجود.' });
    }
    const week = {
      ...weekRes.rows[0],
      start_date: toIsoDate(weekRes.rows[0].start_date),
      end_date: toIsoDate(weekRes.rows[0].end_date),
    };

    const roundsRes = await db.query(
      `SELECT g.id, g.week_id, g.member_id, g.round_number, g.points, g.round_date, g.notes, g.created_at,
              m.player_name, m.uid, m.avatar_url, u.display_name AS moderator_name
       FROM guild_war_rounds g
       JOIN members m ON m.id = g.member_id
       LEFT JOIN users u ON u.id = g.recorded_by
       WHERE g.week_id = $1
       ORDER BY g.round_number DESC, g.points DESC`,
      [weekId]
    );

    const rounds = roundsRes.rows.map((r) => ({ ...r, round_date: toIsoDate(r.round_date) }));

    // Round summaries 1..12
    const roundSummaries = [];
    for (let r = 1; r <= 12; r++) {
      const entries = rounds.filter((x) => x.round_number === r);
      const totalPoints = entries.reduce((acc, x) => acc + x.points, 0);
      const topEntry = entries.slice().sort((a, b) => b.points - a.points)[0] || null;
      roundSummaries.push({
        roundNumber: r,
        totalPoints,
        participants: entries.length,
        roundDate: entries[0]?.round_date || null,
        topPlayer: topEntry ? { playerName: topEntry.player_name, points: topEntry.points } : null,
      });
    }

    // Member rankings for this week
    const memberMap = new Map();
    for (const r of rounds) {
      if (!memberMap.has(r.member_id)) {
        memberMap.set(r.member_id, {
          memberId: r.member_id,
          playerName: r.player_name,
          uid: r.uid,
          avatarUrl: r.avatar_url,
          totalPoints: 0,
          roundsCompleted: 0,
          bestRoundPoints: 0,
        });
      }
      const item = memberMap.get(r.member_id);
      item.totalPoints += r.points;
      item.roundsCompleted += 1;
      if (r.points > item.bestRoundPoints) item.bestRoundPoints = r.points;
    }

    const leaderboard = Array.from(memberMap.values())
      .map((m) => ({
        ...m,
        avgPoints: m.roundsCompleted > 0 ? Math.round(m.totalPoints / m.roundsCompleted) : 0,
      }))
      .sort((a, b) => b.totalPoints - a.totalPoints || b.roundsCompleted - a.roundsCompleted);

    const totalGuildPoints = rounds.reduce((acc, r) => acc + r.points, 0);
    const completedRounds = roundSummaries.filter((s) => s.participants > 0).length;

    res.json({
      week,
      rounds,
      roundSummaries,
      leaderboard,
      summary: {
        totalGuildPoints,
        completedRounds,
        totalEntries: rounds.length,
        avgPointsPerRound: completedRounds > 0 ? Math.round(totalGuildPoints / completedRounds) : 0,
        bestMember: leaderboard[0] || null,
      },
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/guild-war/rounds', requireAuth, async (req, res, next) => {
  try {
    const activeWeek = await getActiveWeek();
    const memberId = Number(req.body?.memberId);
    const roundNumber = Number(req.body?.roundNumber);
    const points = parsePositiveInt(req.body?.points, -1);
    const roundDate = toIsoDate(req.body?.roundDate) || new Date().toISOString().slice(0, 10);
    const notes = String(req.body?.notes || '').trim();
    const overwrite = Boolean(req.body?.overwrite);

    if (!memberId) return res.status(400).json({ error: 'يرجى اختيار اللاعب.' });
    if (!Number.isInteger(roundNumber) || roundNumber < 1 || roundNumber > 12) {
      return res.status(400).json({ error: 'رقم الجولة يجب أن يكون بين 1 و 12.' });
    }
    if (points < 0) {
      return res.status(400).json({ error: 'يرجى إدخال نقاط صحيحة (0 أو أكثر).' });
    }

    const memberRes = await db.query('SELECT id, player_name, uid FROM members WHERE id = $1', [memberId]);
    if (!memberRes.rows.length) {
      return res.status(404).json({ error: 'العضو غير موجود.' });
    }
    const member = memberRes.rows[0];

    const existingRes = await db.query(
      'SELECT id, points FROM guild_war_rounds WHERE week_id = $1 AND member_id = $2 AND round_number = $3',
      [activeWeek.id, memberId, roundNumber]
    );

    if (existingRes.rows.length && !overwrite) {
      return res.status(409).json({
        error: `يوجد سجل مسبق للاعب ${member.player_name} في الجولة ${roundNumber} (${existingRes.rows[0].points} نقطة). فعّل خيار التحديث أو عدّل السجل من الجدول.`,
        existingId: existingRes.rows[0].id,
      });
    }

    await db.transaction(async (tx) => {
      if (existingRes.rows.length) {
        await tx.query(
          `UPDATE guild_war_rounds
           SET points = $1, round_date = $2, notes = $3, recorded_by = $4, updated_at = NOW()
           WHERE id = $5`,
          [points, roundDate, notes, req.user.id, existingRes.rows[0].id]
        );
        await logActivity(
          tx,
          req.user,
          'تحديث نقاط حرب الكلان',
          'guild_war',
          existingRes.rows[0].id,
          `تحديث نقاط ${member.player_name} في الجولة ${roundNumber} إلى ${points} نقطة`
        );
      } else {
        const ins = await tx.query(
          `INSERT INTO guild_war_rounds (week_id, member_id, round_number, points, round_date, notes, recorded_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           RETURNING id`,
          [activeWeek.id, memberId, roundNumber, points, roundDate, notes, req.user.id]
        );
        await logActivity(
          tx,
          req.user,
          'تسجيل نقاط حرب الكلان',
          'guild_war',
          ins.rows[0].id,
          `تسجيل ${points} نقطة للاعب ${member.player_name} في الجولة ${roundNumber}`
        );
      }
    });

    broadcastUpdate('guild_war');
    res.status(201).json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.put('/api/guild-war/rounds/:id', requireAuth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const points = parsePositiveInt(req.body?.points, -1);
    const roundDate = toIsoDate(req.body?.roundDate);
    const notes = String(req.body?.notes || '').trim();
    const roundNumber = Number(req.body?.roundNumber);

    if (points < 0) return res.status(400).json({ error: 'النقاط يجب أن تكون 0 أو أكثر.' });
    if (!Number.isInteger(roundNumber) || roundNumber < 1 || roundNumber > 12) {
      return res.status(400).json({ error: 'رقم الجولة يجب أن يكون بين 1 و 12.' });
    }

    const cur = await db.query(
      `SELECT g.*, m.player_name FROM guild_war_rounds g JOIN members m ON m.id = g.member_id WHERE g.id = $1`,
      [id]
    );
    if (!cur.rows.length) return res.status(404).json({ error: 'السجل غير موجود.' });

    await db.transaction(async (tx) => {
      await tx.query(
        `UPDATE guild_war_rounds
         SET round_number = $1, points = $2, round_date = COALESCE($3, round_date), notes = $4, recorded_by = $5, updated_at = NOW()
         WHERE id = $6`,
        [roundNumber, points, roundDate, notes, req.user.id, id]
      );
      await logActivity(
        tx,
        req.user,
        'تعديل نقاط حرب الكلان',
        'guild_war',
        id,
        `تعديل نقاط ${cur.rows[0].player_name} (الجولة ${roundNumber}) إلى ${points} نقطة`
      );
    });

    broadcastUpdate('guild_war');
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/guild-war/rounds/:id', requireAuth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const cur = await db.query(
      `SELECT g.*, m.player_name FROM guild_war_rounds g JOIN members m ON m.id = g.member_id WHERE g.id = $1`,
      [id]
    );
    if (!cur.rows.length) return res.status(404).json({ error: 'السجل غير موجود.' });

    await db.transaction(async (tx) => {
      await tx.query('DELETE FROM guild_war_rounds WHERE id = $1', [id]);
      await logActivity(
        tx,
        req.user,
        'حذف سجل حرب الكلان',
        'guild_war',
        id,
        `حذف سجل الجولة ${cur.rows[0].round_number} للاعب ${cur.rows[0].player_name}`
      );
    });

    broadcastUpdate('guild_war');
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ==================== WEEKLY GLORY & ACTIVITY + ARCHIVE/RESET ====================

app.get('/api/weekly-stats', requireAuth, async (req, res, next) => {
  try {
    const activeWeek = await getActiveWeek();
    const weekId = req.query.weekId ? Number(req.query.weekId) : activeWeek.id;

    const weekRes = await db.query('SELECT * FROM weeks WHERE id = $1', [weekId]);
    if (!weekRes.rows.length) {
      return res.status(404).json({ error: 'الأسبوع غير موجود.' });
    }

    const { rows } = await db.query(
      `SELECT
         m.id AS member_id, m.player_name, m.uid, m.avatar_url, m.status,
         COALESCE(ws.glory, 0)::int AS glory,
         COALESCE(ws.activity_score, 0)::int AS activity_score,
         COALESCE(ws.contribution, 0)::int AS contribution,
         COALESCE(ws.notes, '') AS notes,
         ws.updated_at,
         u.display_name AS updated_by_name,
         COALESCE(all_ws.total_glory, 0)::bigint AS total_glory
       FROM members m
       LEFT JOIN weekly_stats ws ON ws.member_id = m.id AND ws.week_id = $1
       LEFT JOIN users u ON u.id = ws.updated_by
       LEFT JOIN (
         SELECT member_id, SUM(glory) AS total_glory
         FROM weekly_stats
         GROUP BY member_id
       ) all_ws ON all_ws.member_id = m.id
       ORDER BY COALESCE(ws.glory, 0) DESC, COALESCE(ws.activity_score, 0) DESC, m.player_name ASC`,
      [weekId]
    );

    const records = rows.map((r) => ({ ...r, total_glory: Number(r.total_glory || 0) }));
    const totalWeeklyGlory = records.reduce((s, r) => s + r.glory, 0);
    const totalWeeklyActivity = records.reduce((s, r) => s + r.activity_score, 0);
    const totalWeeklyContribution = records.reduce((s, r) => s + r.contribution, 0);

    res.json({
      week: {
        ...weekRes.rows[0],
        start_date: toIsoDate(weekRes.rows[0].start_date),
        end_date: toIsoDate(weekRes.rows[0].end_date),
      },
      records,
      summary: {
        totalWeeklyGlory,
        totalWeeklyActivity,
        totalWeeklyContribution,
      },
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/weekly-stats', requireAuth, async (req, res, next) => {
  try {
    const activeWeek = await getActiveWeek();
    const memberId = Number(req.body?.memberId);
    const glory = parsePositiveInt(req.body?.glory, -1);
    const activityScore = parsePositiveInt(req.body?.activityScore, -1);
    const contribution = parsePositiveInt(req.body?.contribution, -1);
    const notes = String(req.body?.notes || '').trim();

    if (!memberId) return res.status(400).json({ error: 'يرجى اختيار العضو.' });
    if (glory < 0 || activityScore < 0 || contribution < 0) {
      return res.status(400).json({ error: 'القيم يجب أن تكون أرقاماً صحيحة (0 أو أكثر).' });
    }

    const memberRes = await db.query('SELECT id, player_name FROM members WHERE id = $1', [memberId]);
    if (!memberRes.rows.length) return res.status(404).json({ error: 'العضو غير موجود.' });

    await db.transaction(async (tx) => {
      await tx.query(
        `INSERT INTO weekly_stats (week_id, member_id, glory, activity_score, contribution, notes, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (week_id, member_id)
         DO UPDATE SET
           glory = EXCLUDED.glory,
           activity_score = EXCLUDED.activity_score,
           contribution = EXCLUDED.contribution,
           notes = EXCLUDED.notes,
           updated_by = EXCLUDED.updated_by,
           updated_at = NOW()`,
        [activeWeek.id, memberId, glory, activityScore, contribution, notes, req.user.id]
      );
      await logActivity(
        tx,
        req.user,
        'تحديث المجد الأسبوعي',
        'weekly_stats',
        memberId,
        `تحديث ${memberRes.rows[0].player_name}: مجد ${glory}، نشاط ${activityScore}، مساهمة ${contribution}`
      );
    });

    broadcastUpdate('weekly_stats');
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/weeks/archive-and-reset', requireAuth, async (req, res, next) => {
  try {
    const customTitle = String(req.body?.nextTitle || '').trim();

    const result = await db.transaction(async (tx) => {
      const activeWeek = await getActiveWeek(tx);

      await tx.query(
        `UPDATE weeks
         SET is_active = FALSE, end_date = CURRENT_DATE, archived_at = NOW(), archived_by = $1
         WHERE id = $2`,
        [req.user.id, activeWeek.id]
      );

      const nextNum = activeWeek.week_number + 1;
      const nextTitle = customTitle || `الأسبوع ${nextNum}`;
      const newWeekRes = await tx.query(
        `INSERT INTO weeks (week_number, title, start_date, is_active)
         VALUES ($1, $2, CURRENT_DATE, TRUE)
         RETURNING *`,
        [nextNum, nextTitle]
      );

      await logActivity(
        tx,
        req.user,
        'أرشفة الأسبوع',
        'week',
        activeWeek.id,
        `أرشفة (${activeWeek.title}) مع حفظ جميع السجلات وبدء (${nextTitle})`
      );

      return { archivedWeek: activeWeek, newWeek: newWeekRes.rows[0] };
    });

    broadcastUpdate('week_reset');
    res.json({
      ok: true,
      archivedWeek: result.archivedWeek,
      newWeek: { ...result.newWeek, start_date: toIsoDate(result.newWeek.start_date) },
    });
  } catch (err) {
    next(err);
  }
});

// ==================== DIAMOND CHARGING MANAGEMENT ====================

app.get('/api/diamonds', requireAuth, async (req, res, next) => {
  try {
    const statusFilter = String(req.query.status || 'all');
    const search = String(req.query.search || '').trim().toLowerCase();

    const summaryRes = await db.query(`
      SELECT
        COALESCE(SUM(diamonds) FILTER (WHERE status = 'completed'), 0)::bigint AS total_guild_diamonds,
        COALESCE(SUM(diamonds) FILTER (WHERE status = 'completed' AND charge_date >= CURRENT_DATE - INTERVAL '7 days'), 0)::bigint AS weekly_diamonds,
        COALESCE(SUM(diamonds) FILTER (WHERE status = 'completed' AND DATE_TRUNC('month', charge_date) = DATE_TRUNC('month', CURRENT_DATE)), 0)::bigint AS monthly_diamonds,
        COUNT(*) FILTER (WHERE status = 'pending')::int AS pending_count,
        COALESCE(SUM(diamonds) FILTER (WHERE status = 'pending'), 0)::bigint AS pending_diamonds,
        COUNT(*)::int AS total_records
      FROM diamond_charges
    `);

    const chargesRes = await db.query(`
      SELECT dc.id, dc.member_id, dc.player_name, dc.player_uid, dc.diamonds, dc.charge_date, dc.status, dc.notes, dc.created_at,
             u.display_name AS moderator_name
      FROM diamond_charges dc
      LEFT JOIN users u ON u.id = dc.recorded_by
      ORDER BY dc.charge_date DESC, dc.id DESC
    `);

    let charges = chargesRes.rows.map((c) => ({ ...c, charge_date: toIsoDate(c.charge_date) }));
    if (statusFilter === 'completed' || statusFilter === 'pending') {
      charges = charges.filter((c) => c.status === statusFilter);
    }
    if (search) {
      charges = charges.filter(
        (c) =>
          c.player_name.toLowerCase().includes(search) ||
          c.player_uid.toLowerCase().includes(search) ||
          (c.notes || '').toLowerCase().includes(search)
      );
    }

    const perMemberRes = await db.query(`
      SELECT player_name, player_uid,
             COALESCE(SUM(diamonds) FILTER (WHERE status = 'completed'), 0)::bigint AS completed_diamonds,
             COALESCE(SUM(diamonds) FILTER (WHERE status = 'pending'), 0)::bigint AS pending_diamonds,
             COUNT(*)::int AS charges_count
      FROM diamond_charges
      GROUP BY player_name, player_uid
      ORDER BY completed_diamonds DESC
    `);

    const s = summaryRes.rows[0];
    res.json({
      summary: {
        totalGuildDiamonds: Number(s.total_guild_diamonds || 0),
        weeklyDiamonds: Number(s.weekly_diamonds || 0),
        monthlyDiamonds: Number(s.monthly_diamonds || 0),
        pendingCount: s.pending_count,
        pendingDiamonds: Number(s.pending_diamonds || 0),
        totalRecords: s.total_records,
      },
      charges,
      perMemberTotals: perMemberRes.rows.map((r) => ({
        ...r,
        completed_diamonds: Number(r.completed_diamonds || 0),
        pending_diamonds: Number(r.pending_diamonds || 0),
      })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/diamonds', requireAuth, async (req, res, next) => {
  try {
    const memberId = req.body?.memberId ? Number(req.body.memberId) : null;
    let playerName = String(req.body?.playerName || '').trim();
    let playerUid = String(req.body?.playerUid || '').trim();
    const diamonds = parsePositiveInt(req.body?.diamonds, 0);
    const chargeDate = toIsoDate(req.body?.chargeDate) || new Date().toISOString().slice(0, 10);
    const status = req.body?.status === 'pending' ? 'pending' : 'completed';
    const notes = String(req.body?.notes || '').trim();

    if (memberId) {
      const mRes = await db.query('SELECT id, player_name, uid FROM members WHERE id = $1', [memberId]);
      if (!mRes.rows.length) return res.status(404).json({ error: 'العضو غير موجود.' });
      playerName = mRes.rows[0].player_name;
      playerUid = mRes.rows[0].uid;
    }

    if (!playerName || !playerUid) {
      return res.status(400).json({ error: 'يرجى تحديد اللاعب ومعرّف اللاعب.' });
    }
    if (diamonds <= 0) {
      return res.status(400).json({ error: 'عدد الجواهر يجب أن يكون أكبر من صفر.' });
    }

    const created = await db.transaction(async (tx) => {
      const ins = await tx.query(
        `INSERT INTO diamond_charges (member_id, player_name, player_uid, diamonds, charge_date, status, notes, recorded_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING *`,
        [memberId, playerName, playerUid, diamonds, chargeDate, status, notes, req.user.id]
      );
      await logActivity(
        tx,
        req.user,
        'تسجيل شحنة جواهر',
        'diamonds',
        ins.rows[0].id,
        `تسجيل شحنة ${diamonds} جوهرة للاعب ${playerName} (${playerUid}) — الحالة: ${status === 'completed' ? 'مكتمل' : 'قيد الانتظار'}`
      );
      return ins.rows[0];
    });

    broadcastUpdate('diamonds');
    res.status(201).json({ charge: { ...created, charge_date: toIsoDate(created.charge_date) } });
  } catch (err) {
    next(err);
  }
});

app.put('/api/diamonds/:id', requireAuth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existingRes = await db.query('SELECT * FROM diamond_charges WHERE id = $1', [id]);
    if (!existingRes.rows.length) return res.status(404).json({ error: 'السجل غير موجود.' });
    const existing = existingRes.rows[0];

    const diamonds = req.body?.diamonds !== undefined ? parsePositiveInt(req.body.diamonds, 0) : existing.diamonds;
    const chargeDate = req.body?.chargeDate ? toIsoDate(req.body.chargeDate) : toIsoDate(existing.charge_date);
    const status = req.body?.status === 'pending' ? 'pending' : req.body?.status === 'completed' ? 'completed' : existing.status;
    const notes = req.body?.notes !== undefined ? String(req.body.notes).trim() : existing.notes;

    if (diamonds <= 0) return res.status(400).json({ error: 'عدد الجواهر يجب أن يكون أكبر من صفر.' });

    await db.transaction(async (tx) => {
      await tx.query(
        `UPDATE diamond_charges
         SET diamonds = $1, charge_date = $2, status = $3, notes = $4, updated_at = NOW()
         WHERE id = $5`,
        [diamonds, chargeDate, status, notes, id]
      );
      await logActivity(
        tx,
        req.user,
        'تحديث شحنة جواهر',
        'diamonds',
        id,
        `تحديث شحنة ${existing.player_name} (${diamonds} جوهرة) — الحالة: ${status === 'completed' ? 'مكتمل' : 'قيد الانتظار'}`
      );
    });

    broadcastUpdate('diamonds');
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/diamonds/:id', requireAuth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existingRes = await db.query('SELECT * FROM diamond_charges WHERE id = $1', [id]);
    if (!existingRes.rows.length) return res.status(404).json({ error: 'السجل غير موجود.' });
    const cur = existingRes.rows[0];

    await db.transaction(async (tx) => {
      await tx.query('DELETE FROM diamond_charges WHERE id = $1', [id]);
      await logActivity(
        tx,
        req.user,
        'حذف شحنة جواهر',
        'diamonds',
        id,
        `حذف سجل شحنة ${cur.diamonds} جوهرة للاعب ${cur.player_name}`
      );
    });

    broadcastUpdate('diamonds');
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ==================== LEADERBOARDS ====================

app.get('/api/leaderboards', requireAuth, async (req, res, next) => {
  try {
    const activeWeek = await getActiveWeek();

    const guildWarWeekly = await db.query(
      `SELECT m.id, m.player_name, m.uid, m.avatar_url, m.status,
              COALESCE(SUM(g.points), 0)::int AS total_points,
              COUNT(g.id)::int AS rounds_completed
       FROM members m
       JOIN guild_war_rounds g ON g.member_id = m.id AND g.week_id = $1
       GROUP BY m.id, m.player_name, m.uid, m.avatar_url, m.status
       ORDER BY total_points DESC, rounds_completed DESC`,
      [activeWeek.id]
    );

    const guildWarAllTime = await db.query(`
      SELECT m.id, m.player_name, m.uid, m.avatar_url, m.status,
             COALESCE(SUM(g.points), 0)::bigint AS total_points,
             COUNT(g.id)::int AS rounds_completed
      FROM members m
      JOIN guild_war_rounds g ON g.member_id = m.id
      GROUP BY m.id, m.player_name, m.uid, m.avatar_url, m.status
      ORDER BY total_points DESC, rounds_completed DESC
    `);

    const weeklyGlory = await db.query(
      `SELECT m.id, m.player_name, m.uid, m.avatar_url, m.status,
              COALESCE(ws.glory, 0)::int AS glory,
              COALESCE(ws.activity_score, 0)::int AS activity_score,
              COALESCE(ws.contribution, 0)::int AS contribution
       FROM members m
       JOIN weekly_stats ws ON ws.member_id = m.id AND ws.week_id = $1
       ORDER BY ws.glory DESC, ws.activity_score DESC`,
      [activeWeek.id]
    );

    const diamondCharging = await db.query(`
      SELECT m.id, m.player_name, m.uid, m.avatar_url, m.status,
             COALESCE(SUM(dc.diamonds), 0)::bigint AS total_diamonds,
             COUNT(dc.id)::int AS charges_count
      FROM members m
      JOIN diamond_charges dc ON dc.member_id = m.id AND dc.status = 'completed'
      GROUP BY m.id, m.player_name, m.uid, m.avatar_url, m.status
      ORDER BY total_diamonds DESC, charges_count DESC
    `);

    res.json({
      activeWeekTitle: activeWeek.title,
      guildWarWeekly: guildWarWeekly.rows,
      guildWarAllTime: guildWarAllTime.rows.map((r) => ({ ...r, total_points: Number(r.total_points || 0) })),
      weeklyGlory: weeklyGlory.rows,
      diamondCharging: diamondCharging.rows.map((r) => ({ ...r, total_diamonds: Number(r.total_diamonds || 0) })),
    });
  } catch (err) {
    next(err);
  }
});

// ==================== HISTORY & REPORTS ====================

app.get('/api/history', requireAuth, async (req, res, next) => {
  try {
    const weeksRes = await db.query(`
      SELECT w.*,
             COALESCE(ws.total_glory, 0)::bigint AS total_glory,
             COALESCE(ws.total_activity, 0)::bigint AS total_activity,
             COALESCE(gw.total_war_points, 0)::bigint AS total_war_points,
             COALESCE(gw.rounds_count, 0)::int AS completed_rounds
      FROM weeks w
      LEFT JOIN (
        SELECT week_id, SUM(glory) AS total_glory, SUM(activity_score) AS total_activity
        FROM weekly_stats
        GROUP BY week_id
      ) ws ON ws.week_id = w.id
      LEFT JOIN (
        SELECT week_id, SUM(points) AS total_war_points, COUNT(DISTINCT round_number) AS rounds_count
        FROM guild_war_rounds
        GROUP BY week_id
      ) gw ON gw.week_id = w.id
      ORDER BY w.week_number DESC
    `);

    const weeks = weeksRes.rows.map((w) => ({
      ...w,
      start_date: toIsoDate(w.start_date),
      end_date: toIsoDate(w.end_date),
      total_glory: Number(w.total_glory || 0),
      total_activity: Number(w.total_activity || 0),
      total_war_points: Number(w.total_war_points || 0),
    }));

    const selectedWeekId = req.query.weekId ? Number(req.query.weekId) : weeks[0]?.id || null;
    let weekDetails = null;

    if (selectedWeekId) {
      const warByWeek = await db.query(
        `SELECT g.*, m.player_name, m.uid, u.display_name AS moderator_name
         FROM guild_war_rounds g
         JOIN members m ON m.id = g.member_id
         LEFT JOIN users u ON u.id = g.recorded_by
         WHERE g.week_id = $1
         ORDER BY g.round_number ASC, g.points DESC`,
        [selectedWeekId]
      );

      const gloryByWeek = await db.query(
        `SELECT ws.*, m.player_name, m.uid, u.display_name AS moderator_name
         FROM weekly_stats ws
         JOIN members m ON m.id = ws.member_id
         LEFT JOIN users u ON u.id = ws.updated_by
         WHERE ws.week_id = $1
         ORDER BY ws.glory DESC, ws.activity_score DESC`,
        [selectedWeekId]
      );

      weekDetails = {
        weekId: selectedWeekId,
        warRounds: warByWeek.rows.map((r) => ({ ...r, round_date: toIsoDate(r.round_date) })),
        gloryRecords: gloryByWeek.rows,
      };
    }

    const logsRes = await db.query(`
      SELECT id, user_id, moderator_name, action_type, entity_type, entity_id, details, created_at
      FROM activity_logs
      ORDER BY created_at DESC
      LIMIT 150
    `);

    res.json({
      weeks,
      weekDetails,
      activityLogs: logsRes.rows,
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/reports/export/excel', requireAuth, async (req, res, next) => {
  try {
    const activeWeek = await getActiveWeek();
    const workbook = new ExcelJS.Workbook();
    workbook.creator = 'LA TEAM BOSS';
    workbook.created = new Date();

    const styleHeader = (sheet) => {
      sheet.views = [{ rightToLeft: true }];
      const headerRow = sheet.getRow(1);
      headerRow.font = { bold: true, color: { argb: 'FFFFFFFF' }, size: 12 };
      headerRow.fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FFFF5500' } };
      headerRow.alignment = { horizontal: 'center', vertical: 'middle' };
      headerRow.height = 26;
    };

    // Sheet 1: Members
    const membersSheet = workbook.addWorksheet('الأعضاء');
    membersSheet.columns = [
      { header: 'اسم اللاعب', key: 'player_name', width: 22 },
      { header: 'معرّف اللاعب', key: 'uid', width: 18 },
      { header: 'تاريخ الانضمام', key: 'joined_at', width: 15 },
      { header: 'الحالة', key: 'status', width: 12 },
      { header: 'المجد الأسبوعي', key: 'weekly_glory', width: 16 },
      { header: 'إجمالي المجد', key: 'total_glory', width: 16 },
      { header: 'النشاط الأسبوعي', key: 'weekly_activity', width: 16 },
      { header: 'نقاط الحرب الأسبوعية', key: 'weekly_war', width: 20 },
      { header: 'إجمالي نقاط الحرب', key: 'total_war', width: 18 },
      { header: 'إجمالي الجواهر', key: 'total_diamonds', width: 16 },
    ];
    styleHeader(membersSheet);

    const membersData = await db.query(
      `SELECT m.player_name, m.uid, m.joined_at, m.status,
              COALESCE(ws_cur.glory, 0)::int AS weekly_glory,
              COALESCE(ws_all.total_glory, 0)::bigint AS total_glory,
              COALESCE(ws_cur.activity_score, 0)::int AS weekly_activity,
              COALESCE(gw_cur.weekly_war, 0)::int AS weekly_war,
              COALESCE(gw_all.total_war, 0)::bigint AS total_war,
              COALESCE(dc.total_diamonds, 0)::bigint AS total_diamonds
       FROM members m
       LEFT JOIN weekly_stats ws_cur ON ws_cur.member_id = m.id AND ws_cur.week_id = $1
       LEFT JOIN (SELECT member_id, SUM(glory) AS total_glory FROM weekly_stats GROUP BY member_id) ws_all ON ws_all.member_id = m.id
       LEFT JOIN (SELECT member_id, SUM(points) AS weekly_war FROM guild_war_rounds WHERE week_id = $1 GROUP BY member_id) gw_cur ON gw_cur.member_id = m.id
       LEFT JOIN (SELECT member_id, SUM(points) AS total_war FROM guild_war_rounds GROUP BY member_id) gw_all ON gw_all.member_id = m.id
       LEFT JOIN (SELECT member_id, SUM(diamonds) AS total_diamonds FROM diamond_charges WHERE status = 'completed' GROUP BY member_id) dc ON dc.member_id = m.id
       ORDER BY weekly_war DESC`,
      [activeWeek.id]
    );
    for (const r of membersData.rows) {
      membersSheet.addRow({
        ...r,
        joined_at: toIsoDate(r.joined_at),
        status: r.status === 'active' ? 'نشط' : 'غير نشط',
        total_glory: Number(r.total_glory),
        total_war: Number(r.total_war),
        total_diamonds: Number(r.total_diamonds),
      });
    }

    // Sheet 2: Guild War Rounds
    const warSheet = workbook.addWorksheet('حرب الكلان');
    warSheet.columns = [
      { header: 'الأسبوع', key: 'week_title', width: 22 },
      { header: 'الجولة', key: 'round_number', width: 10 },
      { header: 'اللاعب', key: 'player_name', width: 20 },
      { header: 'معرّف اللاعب', key: 'uid', width: 16 },
      { header: 'النقاط', key: 'points', width: 12 },
      { header: 'التاريخ', key: 'round_date', width: 15 },
      { header: 'المسجّل', key: 'moderator_name', width: 20 },
      { header: 'ملاحظات', key: 'notes', width: 28 },
    ];
    styleHeader(warSheet);
    const warData = await db.query(`
      SELECT w.title AS week_title, g.round_number, m.player_name, m.uid, g.points, g.round_date, u.display_name AS moderator_name, g.notes
      FROM guild_war_rounds g
      JOIN weeks w ON w.id = g.week_id
      JOIN members m ON m.id = g.member_id
      LEFT JOIN users u ON u.id = g.recorded_by
      ORDER BY w.week_number DESC, g.round_number ASC, g.points DESC
    `);
    for (const r of warData.rows) {
      warSheet.addRow({ ...r, round_date: toIsoDate(r.round_date) });
    }

    // Sheet 3: Diamond Charges
    const gemSheet = workbook.addWorksheet('شحن الجواهر');
    gemSheet.columns = [
      { header: 'اللاعب', key: 'player_name', width: 20 },
      { header: 'معرّف اللاعب', key: 'player_uid', width: 16 },
      { header: 'عدد الجواهر', key: 'diamonds', width: 14 },
      { header: 'التاريخ', key: 'charge_date', width: 15 },
      { header: 'الحالة', key: 'status', width: 14 },
      { header: 'المشرف', key: 'moderator_name', width: 20 },
      { header: 'ملاحظات', key: 'notes', width: 28 },
    ];
    styleHeader(gemSheet);
    const gemData = await db.query(`
      SELECT dc.player_name, dc.player_uid, dc.diamonds, dc.charge_date, dc.status, u.display_name AS moderator_name, dc.notes
      FROM diamond_charges dc
      LEFT JOIN users u ON u.id = dc.recorded_by
      ORDER BY dc.charge_date DESC, dc.id DESC
    `);
    for (const r of gemData.rows) {
      gemSheet.addRow({
        ...r,
        charge_date: toIsoDate(r.charge_date),
        status: r.status === 'completed' ? 'مكتمل' : 'قيد الانتظار',
      });
    }

    // Sheet 4: Activity Logs
    const logSheet = workbook.addWorksheet('سجل المشرفين');
    logSheet.columns = [
      { header: 'المشرف', key: 'moderator_name', width: 22 },
      { header: 'الإجراء', key: 'action_type', width: 22 },
      { header: 'التفاصيل', key: 'details', width: 48 },
      { header: 'التوقيت', key: 'created_at', width: 22 },
    ];
    styleHeader(logSheet);
    const logData = await db.query('SELECT moderator_name, action_type, details, created_at FROM activity_logs ORDER BY created_at DESC LIMIT 300');
    for (const r of logData.rows) {
      logSheet.addRow({
        ...r,
        created_at: new Date(r.created_at).toLocaleString('ar-EG'),
      });
    }

    const buffer = await workbook.xlsx.writeBuffer();
    const filename = `LA_TEAM_BOSS_${new Date().toISOString().slice(0, 10)}.xlsx`;
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(Buffer.from(buffer));
  } catch (err) {
    next(err);
  }
});

// SPA fallback for frontend routes
app.use((req, res, next) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'المسار المطلوب غير موجود.' });
  }
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(500).json({ error: 'حدث خطأ غير متوقع في الخادم.' });
});

async function start() {
  await db.initDb();
  await ensureSeedData();
  app.listen(PORT, () => {
    console.log(`LA TEAM BOSS server running on http://localhost:${PORT} [${db.getDbMode()}]`);
  });
}

start().catch((err) => {
  console.error('Failed to start LA TEAM BOSS server:', err);
  process.exit(1);
});
