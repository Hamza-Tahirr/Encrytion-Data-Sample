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

/* The web process is allowed exactly these database capabilities and no more.
 *
 * This is checked at startup against SHOW GRANTS. Keeping the check here matters:
 * a carefully written provisioning script is not proof that the unlocked app vault still points at
 * the restricted account six months later. If somebody accidentally puts an
 * administrator back into DB_USER, the safest behaviour is to refuse to open the
 * HTTP port and explain why.
 */
function expectedApplicationGrants() {
  const database = config.db.database;
  return new Map([
    ['*.*', new Set(['USAGE'])],
    [`${database}.candidates`, new Set(['SELECT', 'INSERT', 'UPDATE'])],
    [`${database}.resumes`, new Set(['SELECT', 'INSERT'])],
    [`${database}.audit_log`, new Set(['SELECT', 'INSERT'])],
    [`${database}.audit_chain_head`, new Set(['SELECT', 'UPDATE'])],
    [`${database}.v_candidate_submissions`, new Set(['SELECT'])],
  ]);
}

function parseGrantLine(line) {
  const raw = String(line);
  const match = /^GRANT (.+?) ON (\S+) TO /i.exec(raw);
  if (!match) return null;
  return {
    scope: match[2].replace(/`/g, ''),
    privileges: match[1]
      .split(',')
      .map((value) => value.trim().toUpperCase()),
    /* SHOW GRANTS appends this after the account expression. It is authority to
     * delegate privileges and is therefore excessive even when the verbs before
     * it happen to match our allowlist exactly. */
    grantOption: /\bWITH\s+GRANT\s+OPTION\b/i.test(raw),
  };
}

async function verifyLeastPrivilegeGrants(conn) {
  const [rows] = await conn.query('SHOW GRANTS');
  const expected = expectedApplicationGrants();
  const seen = new Map();
  const unexpected = [];

  for (const row of rows) {
    const raw = String(Object.values(row)[0] || '');
    const parsed = parseGrantLine(raw);
    if (!parsed) {
      /* A role grant has no "ON <scope>". Roles can add effective privileges
       * that are not visible in the table grants below, so accepting one here
       * would make the exact allowlist meaningless. */
      unexpected.push(raw || '(unreadable SHOW GRANTS row)');
      continue;
    }

    const allowed = expected.get(parsed.scope);
    if (!allowed || parsed.grantOption) {
      unexpected.push(raw);
      continue;
    }

    if (!seen.has(parsed.scope)) seen.set(parsed.scope, new Set());
    for (const privilege of parsed.privileges) {
      /* Column-scoped grants such as SELECT(email_ct) are not equivalent to the
       * table grant in the allowlist. Do not erase the parenthesised scope while
       * parsing or a weaker/different grant can masquerade as the required one. */
      if (
        privilege.includes('(') ||
        privilege === 'ALL' ||
        privilege === 'ALL PRIVILEGES' ||
        !allowed.has(privilege)
      ) {
        unexpected.push(raw);
      } else {
        seen.get(parsed.scope).add(privilege);
      }
    }
  }

  const missing = [];
  for (const [scope, required] of expected) {
    const present = seen.get(scope) || new Set();
    for (const privilege of required) {
      if (!present.has(privilege)) missing.push(`${privilege} ON ${scope}`);
    }
  }

  if (unexpected.length > 0 || missing.length > 0) {
    const err = new Error(
      'The web application database account is not the exact least-privilege account. ' +
        'Refusing to start with excessive or incomplete grants.\n' +
        (unexpected.length
          ? `  Unexpected grant(s):\n  - ${[...new Set(unexpected)].join('\n  - ')}\n`
          : '') +
        (missing.length ? `  Missing grant(s):\n  - ${missing.join('\n  - ')}\n` : '') +
        '  Repair and verify it with:  npm run db:app-user'
    );
    err.code = 'APP_DB_GRANTS_UNSAFE';
    throw err;
  }

  return true;
}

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
  let commitStarted = false;
  try {
    await conn.beginTransaction();
    const result = await callback(conn);
    commitStarted = true;
    await conn.commit();
    return result;
  } catch (err) {
    /* A network failure while COMMIT is in flight has an ambiguous outcome: the
     * server may have committed and only the acknowledgement was lost. Callers
     * that also wrote a filesystem object must reconcile against the database
     * before deleting that object, or they can turn a successful commit into a
     * broken row that points at a missing file. */
    if (commitStarted && err && typeof err === 'object') {
      err.transactionCommitUncertain = true;
    }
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

    await verifyLeastPrivilegeGrants(conn);

    // information_schema is a built-in database that describes the database.
    // Here we ask it "do my tables exist?" instead of guessing.
    /* The audit tables are checked here too, and that is deliberate. Without this,
     * a missing audit schema would surface as a failed login hours later, buried in
     * a caught error - and audit.record() tolerates failures by design, so it could
     * go unnoticed for a long time. A table this application depends on for its
     * integrity guarantees should stop startup, not degrade quietly. */
    const REQUIRED = ['candidates', 'resumes', 'audit_log', 'audit_chain_head'];

    const [tables] = await conn.query(
      `SELECT TABLE_NAME
         FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = ?
          AND TABLE_NAME IN ('candidates', 'resumes', 'audit_log', 'audit_chain_head')`,
      [config.db.database]
    );

    const found = tables.map((t) => t.TABLE_NAME);
    const missing = REQUIRED.filter((t) => !found.includes(t));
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

module.exports = {
  pool,
  query,
  withTransaction,
  verifyConnection,
  verifyLeastPrivilegeGrants,
  parseGrantLine,
  expectedApplicationGrants,
  close,
};
