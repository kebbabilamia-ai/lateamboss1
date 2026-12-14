const db = require('./db');
const { hashPassword } = require('./auth');

const DEFAULT_ACCOUNTS = [
  { slotNumber: 0, username: 'lateamboss', displayName: 'قائد LA TEAM BOSS', role: 'owner', password: 'admin@lateamboss' },
  { slotNumber: 1, username: 'mod1', displayName: 'المشرف الأول', role: 'moderator', password: 'Mod1@2026!' },
  { slotNumber: 2, username: 'mod2', displayName: 'المشرف الثاني', role: 'moderator', password: 'Mod2@2026!' },
  { slotNumber: 3, username: 'mod3', displayName: 'المشرف الثالث', role: 'moderator', password: 'Mod3@2026!' },
  { slotNumber: 4, username: 'mod4', displayName: 'المشرف الرابع', role: 'moderator', password: 'Mod4@2026!' },
  { slotNumber: 5, username: 'mod5', displayName: 'المشرف الخامس', role: 'moderator', password: 'Mod5@2026!' },
];

async function ensureSeedData() {
  await db.transaction(async (tx) => {
    const existingUsers = await tx.query('SELECT COUNT(*)::int AS cnt FROM users');
    if (existingUsers.rows[0].cnt === 0) {
      for (const acc of DEFAULT_ACCOUNTS) {
        await tx.query(
          `INSERT INTO users (slot_number, username, display_name, role, password_hash, is_active)
           VALUES ($1, $2, $3, $4, $5, TRUE)`,
          [acc.slotNumber, acc.username, acc.displayName, acc.role, hashPassword(acc.password)]
        );
      }
    }

    const activeWeek = await tx.query('SELECT id FROM weeks WHERE is_active = TRUE LIMIT 1');
    if (activeWeek.rows.length === 0) {
      const maxWeek = await tx.query('SELECT COALESCE(MAX(week_number), 0)::int AS max_num FROM weeks');
      const nextNum = maxWeek.rows[0].max_num + 1;
      await tx.query(
        `INSERT INTO weeks (week_number, title, start_date, is_active)
         VALUES ($1, $2, CURRENT_DATE, TRUE)`,
        [nextNum, `الأسبوع ${nextNum}`]
      );
    }
  });
}

module.exports = {
  ensureSeedData,
};
