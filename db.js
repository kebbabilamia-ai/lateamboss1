const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');
const { PGlite } = require('@electric-sql/pglite');

let mode = 'pglite';
let pgliteInstance = null;
let pgPool = null;
let initialized = false;

async function initDb() {
  if (initialized) return;

  const databaseUrl = process.env.DATABASE_URL && process.env.DATABASE_URL.trim();
  if (databaseUrl) {
    mode = 'postgres';
    const useSsl = !databaseUrl.includes('localhost') && !databaseUrl.includes('127.0.0.1');
    pgPool = new Pool({
      connectionString: databaseUrl,
      ssl: useSsl ? { rejectUnauthorized: false } : false,
    });
    await pgPool.query('SELECT 1');
  } else {
    mode = 'pglite';
    const dataDir = path.join(__dirname, 'data', 'pgdata');
    fs.mkdirSync(dataDir, { recursive: true });
    pgliteInstance = new PGlite(dataDir);
    await pgliteInstance.waitReady;
  }

  const schemaSql = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
  await exec(schemaSql);
  initialized = true;
}

async function query(sql, params = []) {
  await initDb();
  if (mode === 'postgres') {
    const res = await pgPool.query(sql, params);
    return res;
  }
  const res = await pgliteInstance.query(sql, params);
  return res;
}

async function exec(sql) {
  if (mode === 'postgres') {
    await pgPool.query(sql);
    return;
  }
  await pgliteInstance.exec(sql);
}

async function transaction(fn) {
  await initDb();
  if (mode === 'postgres') {
    const client = await pgPool.connect();
    try {
      await client.query('BEGIN');
      const tx = {
        query: (sql, params = []) => client.query(sql, params),
      };
      const result = await fn(tx);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  } else {
    return await pgliteInstance.transaction(async (tx) => {
      return await fn({
        query: (sql, params = []) => tx.query(sql, params),
      });
    });
  }
}

function getDbMode() {
  return mode === 'postgres' ? 'PostgreSQL خارجي / Supabase' : 'PostgreSQL مدمج (تخزين دائم)';
}

module.exports = {
  initDb,
  query,
  exec,
  transaction,
  getDbMode,
};
