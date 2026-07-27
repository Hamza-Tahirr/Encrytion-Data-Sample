/**
 * scripts/check-db.js
 * ---------------------------------------------------------------------------
 *   npm run db:check
 *
 * Prints what actually exists in your database: tables, every column and its
 * type, the indexes, the foreign keys, row counts and the most recent rows.
 *
 * Learn to run this whenever something looks wrong. Beginners tend to guess at
 * what the database contains; this shows you. Every query below reads from
 * `information_schema`, MySQL's built-in database that describes all the others.
 */

'use strict';

const mysql = require('mysql2/promise');
const config = require('../src/config');

async function main() {
  let connection;
  try {
    connection = await mysql.createConnection({
      host: config.db.host,
      port: config.db.port,
      user: config.db.user,
      password: config.db.password,
      database: config.db.database,
      connectTimeout: 10_000,
    });

    const [[server]] = await connection.query(
      'SELECT VERSION() AS mysql_version, DATABASE() AS current_db, CURRENT_USER() AS current_user_'
    );

    console.log('\n=== SERVER ===');
    console.log(`  MySQL version : ${server.mysql_version}`);
    console.log(`  Host / port   : ${config.db.host}:${config.db.port}`);
    console.log(`  Database      : ${server.current_db}`);
    console.log(`  Logged in as  : ${server.current_user_}`);

    /* --- what privileges does this user have? --------------------------- */
    const [grants] = await connection.query('SHOW GRANTS FOR CURRENT_USER()');
    console.log('\n=== PRIVILEGES OF THIS USER ===');
    grants.forEach((row) => console.log(`  ${Object.values(row)[0]}`));
    // Worth reading. If you see "ALL PRIVILEGES ON *.*" then the website is
    // running with god rights - see db/02_least_privilege_user.sql.

    /* --- tables --------------------------------------------------------- */
    const [tables] = await connection.query(
      `SELECT TABLE_NAME, TABLE_TYPE, ENGINE, TABLE_ROWS, TABLE_COLLATION
         FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = ?
        ORDER BY TABLE_TYPE, TABLE_NAME`,
      [config.db.database]
    );
    console.log('\n=== TABLES & VIEWS ===');
    console.table(
      tables.map((t) => ({
        name: t.TABLE_NAME,
        type: t.TABLE_TYPE, // BASE TABLE or VIEW
        engine: t.ENGINE || '-',
        // TABLE_ROWS is an ESTIMATE for InnoDB, not an exact count. The real
        // counts come further down via COUNT(*).
        approx_rows: t.TABLE_ROWS ?? '-',
        collation: t.TABLE_COLLATION || '-',
      }))
    );

    /* --- columns -------------------------------------------------------- */
    for (const tableName of ['candidates', 'resumes']) {
      const [columns] = await connection.query(
        `SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY,
                COLUMN_DEFAULT, EXTRA
           FROM information_schema.COLUMNS
          WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
          ORDER BY ORDINAL_POSITION`,
        [config.db.database, tableName]
      );
      if (columns.length === 0) {
        console.log(`\n!!! Table "${tableName}" does not exist. Run: npm run db:setup`);
        continue;
      }
      console.log(`\n=== COLUMNS: ${tableName} ===`);
      console.table(
        columns.map((c) => ({
          column: c.COLUMN_NAME,
          type: c.COLUMN_TYPE,
          nullable: c.IS_NULLABLE, // NO = the NOT NULL constraint is in force
          key: c.COLUMN_KEY, // PRI = primary, UNI = unique, MUL = indexed
          default: c.COLUMN_DEFAULT ?? '(none)',
          extra: c.EXTRA || '',
        }))
      );
    }

    /* --- indexes -------------------------------------------------------- */
    const [indexes] = await connection.query(
      `SELECT TABLE_NAME, INDEX_NAME, NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME, INDEX_TYPE
         FROM information_schema.STATISTICS
        WHERE TABLE_SCHEMA = ? AND TABLE_NAME IN ('candidates', 'resumes')
        ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX`,
      [config.db.database]
    );
    console.log('\n=== INDEXES ===');
    console.table(
      indexes.map((i) => ({
        table: i.TABLE_NAME,
        index: i.INDEX_NAME,
        column: i.COLUMN_NAME,
        // NON_UNIQUE = 0 means it IS unique. Confusing naming; that is MySQL.
        unique: i.NON_UNIQUE === 0 ? 'YES' : 'no',
        type: i.INDEX_TYPE,
      }))
    );

    /* --- foreign keys --------------------------------------------------- */
    const [fks] = await connection.query(
      `SELECT k.CONSTRAINT_NAME, k.TABLE_NAME, k.COLUMN_NAME,
              k.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME,
              r.DELETE_RULE, r.UPDATE_RULE
         FROM information_schema.KEY_COLUMN_USAGE k
         JOIN information_schema.REFERENTIAL_CONSTRAINTS r
              ON r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
             AND r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA
        WHERE k.TABLE_SCHEMA = ? AND k.REFERENCED_TABLE_NAME IS NOT NULL`,
      [config.db.database]
    );
    console.log('\n=== FOREIGN KEYS (referential integrity) ===');
    if (fks.length === 0) {
      console.log('  none found - that would be a problem, check the schema ran fully.');
    } else {
      console.table(
        fks.map((f) => ({
          name: f.CONSTRAINT_NAME,
          from: `${f.TABLE_NAME}.${f.COLUMN_NAME}`,
          to: `${f.REFERENCED_TABLE_NAME}.${f.REFERENCED_COLUMN_NAME}`,
          on_delete: f.DELETE_RULE,
          on_update: f.UPDATE_RULE,
        }))
      );
    }

    /* --- real row counts ------------------------------------------------ */
    const [[counts]] = await connection.query(
      `SELECT (SELECT COUNT(*) FROM candidates) AS candidates,
              (SELECT COUNT(*) FROM resumes)    AS resumes`
    );
    console.log('\n=== ROW COUNTS (exact) ===');
    console.log(`  candidates : ${counts.candidates}`);
    console.log(`  resumes    : ${counts.resumes}`);

    /* --- encryption status ---------------------------------------------- */
    /* Confirm from the DATABASE's own metadata that the sensitive columns really
     * are binary ciphertext columns, rather than trusting that the migration ran.
     * A VARCHAR here would mean plaintext, or - worse - ciphertext being mangled
     * by charset conversion. */
    const [encCols] = await connection.query(
      `SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE, CHARACTER_MAXIMUM_LENGTH
         FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = ?
          AND TABLE_NAME IN ('candidates', 'resumes')
          AND (COLUMN_NAME LIKE '%\\_ct' OR COLUMN_NAME LIKE '%\\_iv'
               OR COLUMN_NAME IN ('email_blind_index', 'row_mac',
                                  'content_fingerprint', 'file_mac'))
        ORDER BY TABLE_NAME, COLUMN_NAME`,
      [config.db.database]
    );
    console.log('\n=== ENCRYPTION COLUMNS ===');
    if (encCols.length === 0) {
      console.log('  none found - this database is NOT encrypted.');
      console.log('  For an existing plaintext database: npm run db:migrate-encrypt -- --yes');
    } else {
      console.table(
        encCols.map((c) => ({
          table: c.TABLE_NAME,
          column: c.COLUMN_NAME,
          type: c.DATA_TYPE,
          max_bytes: c.CHARACTER_MAXIMUM_LENGTH ?? '-',
          purpose: c.COLUMN_NAME.endsWith('_ct')
            ? 'AES-256-CBC ciphertext'
            : c.COLUMN_NAME.endsWith('_iv')
              ? 'initialisation vector'
              : c.COLUMN_NAME === 'email_blind_index'
                ? 'HMAC - keeps email searchable'
                : c.COLUMN_NAME === 'content_fingerprint'
                  ? 'HMAC - duplicate detection'
                  : 'HMAC - tamper detection',
        }))
      );

      // A plaintext column left behind would silently defeat the whole exercise.
      const leftovers = ['first_name', 'last_name', 'email', 'original_filename', 'sha256_hash'];
      const [stillThere] = await connection.query(
        `SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS
          WHERE TABLE_SCHEMA = ? AND TABLE_NAME IN ('candidates','resumes')
            AND COLUMN_NAME IN (?)`,
        [config.db.database, leftovers]
      );
      if (stillThere.length > 0) {
        console.log('\n  !!! PLAINTEXT COLUMNS STILL PRESENT:');
        stillThere.forEach((c) => console.log(`      ${c.TABLE_NAME}.${c.COLUMN_NAME}`));
        console.log('      The migration did not finish. Run it again.');
      } else {
        console.log('\n  No plaintext personal-data columns remain.');
      }
    }

    /* --- most recent submissions ---------------------------------------- */
    /* The view now returns CIPHERTEXT, so this script cannot render names -
     * decrypting is the application's job. We show the ids, counts and
     * timestamps, which are not encrypted, and point at the script that decrypts.
     * This is a fair illustration of the trade: raw SQL tooling loses the ability
     * to read the data it is inspecting. */
    const [recent] = await connection.query(
      `SELECT candidate_id, resume_count, latest_file_extension,
              latest_file_size_bytes, latest_upload_at, first_seen_at
         FROM v_candidate_submissions
        ORDER BY latest_upload_at DESC
        LIMIT 10`
    );
    console.log('\n=== 10 MOST RECENT SUBMISSIONS (unencrypted columns only) ===');
    if (recent.length === 0) {
      console.log('  (empty - no CVs submitted yet)');
    } else {
      console.table(recent);
      console.log('  Names and emails are encrypted. To read them: npm run db:show');
    }

    /* --- orphan check --------------------------------------------------- */
    /* A consistency audit. If the foreign key is doing its job this must always
     * return 0. Running it proves the constraint is real rather than assumed -
     * and if it ever returns more than 0, the schema was not applied properly. */
    const [[orphans]] = await connection.query(
      `SELECT COUNT(*) AS orphan_resumes
         FROM resumes r
         LEFT JOIN candidates c ON c.id = r.candidate_id
        WHERE c.id IS NULL`
    );
    console.log('\n=== INTEGRITY CHECK ===');
    console.log(
      `  Resumes with no matching candidate: ${orphans.orphan_resumes}` +
        (orphans.orphan_resumes === 0 ? '  (correct - the foreign key is working)' : '  <-- PROBLEM')
    );

    console.log('');
  } catch (err) {
    console.error('\nCheck failed:', err.code || '', err.message);
    if (err.code === 'ER_BAD_DB_ERROR') {
      console.error(`The database "${config.db.database}" does not exist. Run: npm run db:setup`);
    } else if (err.code === 'ER_NO_SUCH_TABLE') {
      console.error('A table or the view is missing. Run: npm run db:setup');
    }
    process.exitCode = 1;
  } finally {
    if (connection) await connection.end();
  }
}

main();
