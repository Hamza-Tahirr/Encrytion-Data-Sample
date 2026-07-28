/**
 * scripts/setup-db.js
 * ---------------------------------------------------------------------------
 * Runs the .sql files in db/ against your MySQL server.
 *
 *   npm run db:setup        -> creates the database, tables, view and audit log
 *   npm run db:app-user -- --apply
 *                           -> explicitly converges the restricted account
 *
 * You could equally paste the SQL into MySQL Workbench. This script exists so
 * that setting up is one repeatable command with clear error messages, which
 * matters when you rebuild the project on another machine.
 */

'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const mysql = require('mysql2/promise');
const config = require('../src/config');
const { loadAdminCredentials } = require('./lib/admin-db');

const DB_DIR = path.join(config.projectRoot, 'db');

async function runSqlFile(connection, filename) {
  const fullPath = path.join(DB_DIR, filename);
  const sql = await fs.readFile(fullPath, 'utf8');

  console.log(`\n>> Running ${filename} ...`);

  /* We send the ENTIRE file as one call with multipleStatements enabled, rather
   * than splitting it on ";" ourselves.
   *
   * Why: a naive split breaks the moment a semicolon appears inside a comment or
   * a string literal - and our schema file is full of explanatory comments. MySQL
   * parses the file correctly; a regex would not.
   *
   * We use .query() here, not .execute(). Prepared statements (execute) allow
   * only ONE statement each - deliberately, since that restriction is part of
   * what makes them injection-proof. This is a trusted local file we wrote
   * ourselves, so multi-statement query() is the right tool. Never point it at
   * anything a user supplied. */
  const results = await connection.query(sql);

  // MySQL returns one result per statement. Print any that carried rows, since
  // the SQL files end with verification SELECTs whose output is worth seeing.
  const resultSets = Array.isArray(results[0]) ? results[0] : [results[0]];
  for (const set of resultSets) {
    if (Array.isArray(set) && set.length > 0 && typeof set[0] === 'object') {
      console.table(set);
    }
  }
  console.log(`   ${filename} completed.`);
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    console.log(
      '\nCreate/update the database schema with the encrypted admin vault.\n\n' +
        '  npm run db:setup\n\n' +
        'The restricted web account is a separate, explicit step:\n' +
        '  npm run db:app-user -- --apply\n'
    );
    return;
  }
  if (args.length > 0) {
    throw new Error(
      `Unknown option "${args[0]}". db:setup no longer accepts --with-app-user; ` +
        'run db:app-user separately.'
    );
  }

  const admin = loadAdminCredentials({ purpose: 'Database setup' });

  console.log('--- CV Collector: database setup ---');
  console.log(`  host     : ${config.db.host}:${config.db.port}`);
  console.log(`  user     : ${admin.user} (CLI admin from ${admin.source})`);
  console.log(`  database : ${config.db.database}`);

  let connection;
  try {
    /* Connect WITHOUT selecting a database.
     *
     * This is essential: the very first thing 01_schema.sql does is CREATE
     * DATABASE. If we asked to connect to `cv_collector` up front, the
     * connection itself would fail with ER_BAD_DB_ERROR on a fresh machine,
     * before we ever got the chance to create it. */
    connection = await mysql.createConnection({
      host: config.db.host,
      port: config.db.port,
      user: admin.user,
      password: admin.password,
      multipleStatements: true,
      connectTimeout: 10_000,
    });

    console.log('\nConnected.');

    await runSqlFile(connection, '01_schema.sql');

    /* The audit log runs after 01 because it lives inside the database 01
     * creates. The restricted account is deliberately handled by db:app-user:
     * account creation, random passwords and exact grant verification do not
     * belong in a static SQL file. */
    await runSqlFile(connection, '05_audit_log.sql');

    console.log('\n=== Setup finished successfully. ===');
    console.log('Next:  npm run db:app-user -- --apply\n');
  } catch (err) {
    console.error('\n*** SETUP FAILED ***\n');

    // Translate the errors you are actually likely to hit into instructions.
    if (err.code === 'ECONNREFUSED') {
      console.error(`Cannot reach MySQL at ${config.db.host}:${config.db.port}.`);
      console.error('  - Is the MySQL service running? Check services.msc for MySQL80.');
      console.error('  - Is the port correct? This machine uses 3307, not 3306.');
    } else if (err.code === 'ER_ACCESS_DENIED_ERROR') {
      console.error(`MySQL refused the admin login for "${admin.user}".`);
      console.error('  Check DB_ADMIN_USER and DB_ADMIN_PASSWORD in the encrypted admin vault.');
    } else if (err.code === 'ER_DBACCESS_DENIED_ERROR' || err.code === 'ER_SPECIFIC_ACCESS_DENIED_ERROR') {
      console.error(`"${admin.user}" lacks permission for this operation.`);
      console.error('  Creating databases/tables needs CREATE and ALTER privileges.');
      console.error('  Keep the administrator only in the separate admin vault.');
    } else {
      console.error(`${err.code || 'Error'}: ${err.message}`);
    }
    console.error('');
    process.exitCode = 1;
  } finally {
    if (connection) await connection.end();
  }
}

main().catch((err) => {
  console.error(`\n*** SETUP FAILED ***\n\n${err.message}\n`);
  process.exitCode = 1;
});
