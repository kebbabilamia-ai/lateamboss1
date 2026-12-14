require('dotenv').config();
const db = require('./db');
const { ensureSeedData } = require('./seed');

(async () => {
  await db.initDb();
  await db.exec('TRUNCATE TABLE activity_logs, diamond_charges, guild_war_rounds, weekly_stats, members, weeks RESTART IDENTITY CASCADE;');
  await db.query('UPDATE users SET display_name = $1 WHERE slot_number = 0', ['قائد LA TEAM BOSS']);
  await ensureSeedData();
  const m = await db.query('SELECT COUNT(*)::int AS c FROM members');
  const w = await db.query('SELECT id, week_number, title FROM weeks');
  const l = await db.query('SELECT COUNT(*)::int AS c FROM activity_logs');
  console.log('Cleaned DB -> Members:', m.rows[0].c, 'Weeks:', w.rows, 'Logs:', l.rows[0].c);
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
