/**
 * scripts/setup-db.js
 * ---------------------------------------------------------------------------
 * Runs the .sql files in db/ against your MySQL server.
 *
 *   npm run db:setup                    -> creates the database, tables, view
 *   npm run db:setup -- --with-app-user -> also creates the restricted cv_app user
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
  // `--with-app-user` after the `--` in the npm command lands in process.argv.
  const withAppUser = process.argv.includes('--with-app-user');

  console.log('--- CV Collector: database setup ---');
  console.log(`  host     : ${config.db.host}:${config.db.port}`);
  console.log(`  user     : ${config.db.user}`);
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
      user: config.db.user,
      password: config.db.password,
      multipleStatements: true,
      connectTimeout: 10_000,
    });

    console.log('\nConnected.');

    await runSqlFile(connection, '01_schema.sql');

    if (withAppUser) {
      await runSqlFile(connection, '02_least_privilege_user.sql');
    } else {
      console.log(
        '\n(Skipped the restricted cv_app user. To create it:\n' +
          '   npm run db:setup -- --with-app-user )'
      );
    }

    console.log('\n=== Setup finished successfully. ===');
    console.log('Next:  npm start\n');
  } catch (err) {
    console.error('\n*** SETUP FAILED ***\n');

    // Translate the errors you are actually likely to hit into instructions.
    if (err.code === 'ECONNREFUSED') {
      console.error(`Cannot reach MySQL at ${config.db.host}:${config.db.port}.`);
      console.error('  - Is the MySQL service running? Check services.msc for MySQL80.');
      console.error('  - Is the port correct? This machine uses 3307, not 3306.');
    } else if (err.code === 'ER_ACCESS_DENIED_ERROR') {
      console.error(`MySQL refused the login for "${config.db.user}".`);
      console.error('  Check DB_USER and DB_PASSWORD in .env.');
    } else if (err.code === 'ER_DBACCESS_DENIED_ERROR' || err.code === 'ER_SPECIFIC_ACCESS_DENIED_ERROR') {
      console.error(`"${config.db.user}" lacks permission for this operation.`);
      console.error('  Creating databases/tables needs CREATE. Creating users needs CREATE USER.');
      console.error('  Run the schema as an admin user (HamzaTahir), not as cv_app.');
    } else {
      console.error(`${err.code || 'Error'}: ${err.message}`);
    }
    console.error('');
    process.exitCode = 1;
  } finally {
    if (connection) await connection.end();
  }
}

main();
