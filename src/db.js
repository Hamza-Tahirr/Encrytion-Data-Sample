/**
 * db.js
 * ---------------------------------------------------------------------------
 * Owns the single MySQL connection pool for the whole app.
 *
 * WHAT IS A CONNECTION POOL AND WHY NOT JUST CONNECT EACH TIME?
 *   Opening a MySQL connection is expensive: a TCP handshake plus password
 *   authentication, easily 20-50ms. If you opened one per web request, your
 *   site would crawl, and 200 visitors at once would open 200 connections and
 *   hit MySQL's max_connections limit (151 by default) - the server starts
 *   refusing everyone.
 *
 *   A pool opens a handful of connections once, keeps them alive, and lends
 *   them out. Request finishes -> connection goes back in the pool, ready for
 *   the next visitor. Cheap, and it puts a hard ceiling on how many
 *   connections we can ever consume.
 */

'use strict';

const mysql = require('mysql2/promise');
const config = require('./config');

const pool = mysql.createPool({
  host: config.db.host,
  port: config.db.port,
  user: config.db.user,
  password: config.db.password,
  database: config.db.database,

  // Max simultaneous connections we will ever hold open.
  connectionLimit: config.db.connectionLimit,

  // If all connections are busy, queue the request instead of throwing.
  waitForConnections: true,
  queueLimit: 0, // 0 = unlimited queue

  // Fail fast if MySQL is not reachable, rather than hanging.
  connectTimeout: 10_000,

  // Keep idle connections alive so a firewall/router does not silently kill
  // them, which would surface later as a confusing "socket hang up" error.
  enableKeepAlive: true,
  keepAliveInitialDelay: 10_000,

  // Return DECIMAL/BIGINT as JavaScript strings rather than losing precision.
  // Not critical here, but it is the correct default to get into the habit of.
  decimalNumbers: false,

  // We store DATETIME in the DB. Setting the timezone explicitly means Node
  // and MySQL agree on what "now" means, so timestamps never drift by hours.
  timezone: 'local',

  // Multiple statements in one query() call are DISABLED (this is the default
  // and we rely on it). Leaving it off means that even if an attacker somehow
  // slipped a ";" into a query, they could not append a second statement like
  // "; DROP TABLE candidates". Defence in depth.
  multipleStatements: false,
});

/**
 * Run a query using a PREPARED STATEMENT.
 *
 * THIS IS THE #1 SECURITY RULE OF DATABASES. Never build SQL by gluing
 * strings together:
 *
 *   BAD:  `SELECT * FROM candidates WHERE email = '${email}'`
 *         If email is:  ' OR '1'='1
 *         the query becomes: WHERE email = '' OR '1'='1'   -> returns everyone.
 *         If email is:  '; DROP TABLE candidates; --
 *         you can guess the rest. This is SQL INJECTION.
 *
 *   GOOD: query('SELECT * FROM candidates WHERE email = ?', [email])
 *         The ? is a placeholder. MySQL receives the query SHAPE and the
 *         VALUES as two separate things, and never re-parses the value as
 *         SQL. A value of "'; DROP TABLE candidates; --" is then just a
 *         harmless (very odd) piece of text to search for.
 *
 * mysql2's .execute() uses real server-side prepared statements and caches
 * them, so it is both the safe option AND the fast one.
 */
async function query(sql, params = []) {
  const [rows] = await pool.execute(sql, params);
  return rows;
}

/**
 * Run several statements as ONE ALL-OR-NOTHING UNIT (a TRANSACTION).
 *
 * WHY WE NEED THIS HERE:
 *   Saving a submission touches two tables - `candidates` and `resumes`.
 *   Imagine the candidate row is inserted, then the power cuts out before the
 *   resume row. You are left with a person in the database who has no CV:
 *   corrupt, half-finished data that no code path expects.
 *
 *   A transaction makes both inserts land together, or neither. That is the
 *   "A" in ACID: ATOMICITY - indivisible.
 *
 * Usage:
 *   await withTransaction(async (conn) => {
 *     await conn.execute('INSERT ...');
 *     await conn.execute('INSERT ...');
 *   });
 *
 * If the callback throws anything at all, we ROLL BACK - MySQL undoes every
 * change made inside the transaction, as if it never happened.
 */
async function withTransaction(callback) {
  // Take one dedicated connection. A transaction MUST stay on a single
  // connection - BEGIN on one and COMMIT on another would do nothing useful.
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const result = await callback(conn);
    await conn.commit();
    return result;
  } catch (err) {
    // Rolling back can itself fail (e.g. the connection died). If it does we
    // still want to surface the ORIGINAL error, which is the useful one, so
    // we swallow the rollback error deliberately.
    try {
      await conn.rollback();
    } catch {
      /* ignore - original error is more informative */
    }
    throw err;
  } finally {
    // ALWAYS hand the connection back, success or failure. Forgetting this is
    // the classic "connection leak": the pool slowly empties until the app
    // freezes forever waiting for a free connection. `finally` guarantees it.
    conn.release();
  }
}

/**
 * Verify at startup that we can actually reach MySQL, and that our two tables
 * exist. Better to fail loudly in the terminal than to let the first visitor
 * discover the problem.
 */
async function verifyConnection() {
  const conn = await pool.getConnection();
  try {
    const [[info]] = await conn.query(
      'SELECT VERSION() AS version, DATABASE() AS db, CURRENT_USER() AS user'
    );

    // information_schema is a built-in database that describes the database.
    // Here we ask it "do my tables exist?" instead of guessing.
    const [tables] = await conn.query(
      `SELECT TABLE_NAME
         FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = ?
          AND TABLE_NAME IN ('candidates', 'resumes')`,
      [config.db.database]
    );

    const found = tables.map((t) => t.TABLE_NAME);
    const missing = ['candidates', 'resumes'].filter((t) => !found.includes(t));
    if (missing.length > 0) {
      throw new Error(
        `Connected to MySQL, but these tables are missing: ${missing.join(', ')}. ` +
          `Run the schema first:  npm run db:setup`
      );
    }

    return info;
  } finally {
    conn.release();
  }
}

/** Close every pooled connection. Used for a clean shutdown. */
async function close() {
  await pool.end();
}

module.exports = { pool, query, withTransaction, verifyConnection, close };
