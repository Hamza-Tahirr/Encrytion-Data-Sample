/**
 * scripts/reset-data.js
 * ---------------------------------------------------------------------------
 * Wipes every submission - all candidate rows, all resume rows, and every file
 * in uploads/ - so you can start testing from a clean slate.
 *
 *   node scripts/reset-data.js --yes
 *   node scripts/reset-data.js --yes --include-audit
 *
 * The --yes flag is required. A destructive script that runs the moment you type
 * its name is a script that will eventually destroy something you wanted, so it
 * refuses to do anything without an explicit confirmation.
 *
 * NOTE: this deletes DATA, not the tables. The schema, indexes, foreign keys and
 * the view all survive, so there is no need to run db:setup afterwards.
 *
 * ===========================================================================
 *  --include-audit, AND WHY IT IS A SEPARATE FLAG
 * ===========================================================================
 * By default this leaves the audit log completely alone, and that is deliberate.
 * The audit trail is the one thing in this system designed to be APPEND-ONLY: the
 * application account is granted no DELETE and no UPDATE on `audit_log`
 * (db/02_least_privilege_user.sql), the rows are hash-chained so a deletion from
 * the middle is detectable, and a signed checkpoint is kept OUTSIDE MySQL in
 * logs/audit-head.json specifically so that truncation from the end is detectable
 * too. A "clean slate" command that quietly erased all of that would defeat the
 * mechanism it took all of that work to build - and it would do so on the exact
 * command an operator runs most casually.
 *
 * So wiping the audit trail needs its own flag, typed on purpose. It requires the
 * administrator account, because the application deliberately cannot do it.
 *
 * When you DO pass it, both halves must go together:
 *
 *   * the rows in `audit_log` and `audit_chain_head`, and
 *   * the signed checkpoint file logs/audit-head.json
 *
 * Clearing only one of them leaves the checkpoint claiming a chain position that
 * the table can no longer account for, and `npm run audit:verify` will correctly
 * report tampering on a database that was merely reset. That false alarm is worse
 * than either state on its own, because it teaches the operator to ignore the
 * alarm.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const mysql = require('mysql2/promise');
const config = require('../src/config');
const { loadAdminCredentials } = require('./lib/admin-db');

async function main() {
  if (!process.argv.includes('--yes')) {
    console.log('\nThis deletes ALL candidates, ALL resume rows and ALL uploaded files.');
    console.log('If you are sure, run:\n');
    console.log('    node scripts/reset-data.js --yes\n');
    process.exit(1);
  }

  const admin = loadAdminCredentials({ purpose: 'Database reset' });
  const connection = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: admin.user,
    password: admin.password,
    database: config.db.database,
  });

  try {
    const [[before]] = await connection.query(
      `SELECT (SELECT COUNT(*) FROM candidates) AS candidates,
              (SELECT COUNT(*) FROM resumes)    AS resumes`
    );
    console.log(`Before: ${before.candidates} candidates, ${before.resumes} resumes.`);

    /* Delete from `candidates` only. The resume rows follow automatically via
     * ON DELETE CASCADE on the foreign key - the same mechanism the admin delete
     * button relies on. No need for two DELETE statements. */
    const [result] = await connection.query('DELETE FROM candidates');
    console.log(`Deleted ${result.affectedRows} candidate row(s) (resumes cascaded).`);

    /* Reset the AUTO_INCREMENT counters so the next candidate is id 1 again.
     * Purely cosmetic - ids do not need to be contiguous - but it keeps a fresh
     * test run tidy and easy to read. */
    await connection.query('ALTER TABLE resumes AUTO_INCREMENT = 1');
    await connection.query('ALTER TABLE candidates AUTO_INCREMENT = 1');

    // Now the files. Only ever touch the configured uploads directory.
    let removed = 0;
    if (fs.existsSync(config.upload.dir)) {
      for (const name of fs.readdirSync(config.upload.dir)) {
        const full = path.join(config.upload.dir, name);
        // Skip subdirectories - we only ever write flat files here, so anything
        // else was put there by a human and is not ours to delete.
        if (fs.statSync(full).isFile()) {
          fs.unlinkSync(full);
          removed += 1;
        }
      }
    }
    console.log(`Deleted ${removed} file(s) from ${config.upload.dir}`);

    /* ---------------------------------------------------------------------
     *  THE AUDIT TRAIL - only when explicitly asked. See the header for why.
     * ------------------------------------------------------------------ */
    if (process.argv.includes('--include-audit')) {
      const [[auditBefore]] = await connection.query(
        `SELECT (SELECT COUNT(*) FROM audit_log)        AS entries,
                (SELECT COUNT(*) FROM audit_chain_head) AS heads`
      );
      console.log(
        `\nAudit reset requested: ${auditBefore.entries} log entr(ies), ` +
          `${auditBefore.heads} chain head row(s).`
      );

      /* DELETE, not TRUNCATE. audit_chain_head is referenced by nothing, but
       * TRUNCATE is DDL: it implicitly commits, cannot be rolled back, and on some
       * configurations is refused where DELETE is allowed. For a handful of rows
       * there is no advantage to it and one clear disadvantage. */
      await connection.query('DELETE FROM audit_log');
      await connection.query('ALTER TABLE audit_log AUTO_INCREMENT = 1');

      /* THE HEAD ROW MUST EXIST, EVEN WHEN THE CHAIN IS EMPTY.
       *
       * `audit_chain_head` is a singleton whose ABSENCE is itself an error, not an
       * empty state: src/server.js verifies audit integrity before it will accept
       * traffic, and a missing row is reported as [head-missing] and aborts startup.
       * That is correct - a chain with no head cannot be checked for tail
       * truncation, so refusing to run is the only safe answer.
       *
       * So the reset restores the row to its GENESIS values rather than removing
       * it. Deleting and re-inserting with `(id) VALUES (1)` lets the column
       * defaults from db/05_audit_log.sql apply - last_seq = 0, last_entry_hash =
       * 64 zeros, head_mac = '' - which is byte-for-byte the state a freshly
       * created database is in. Setting those values by hand here would be a second
       * definition of "genesis" that could drift away from the schema's.
       *
       * This was found the hard way: deleting the row and stopping there left the
       * application unable to start at all. */
      await connection.query('DELETE FROM audit_chain_head');
      await connection.query('INSERT INTO `audit_chain_head` (`id`) VALUES (1)');

      /* The signed checkpoint kept outside MySQL. It MUST go at the same time as
       * the rows - a checkpoint that survives an emptied table makes
       * `npm run audit:verify` report tampering on a database that was merely
       * reset. logs/login-codes.enc is the development login-code fallback and is
       * also per-run state, so it goes too. */
      const logsDir = path.join(__dirname, '..', 'logs');
      for (const name of ['audit-head.json', 'login-codes.enc']) {
        const full = path.join(logsDir, name);
        if (fs.existsSync(full)) {
          fs.unlinkSync(full);
          console.log(`Removed logs/${name}`);
        }
      }

      const [[auditAfter]] = await connection.query(
        `SELECT (SELECT COUNT(*) FROM audit_log)        AS entries,
                (SELECT COUNT(*) FROM audit_chain_head) AS heads`
      );
      console.log(
        `Audit now: ${auditAfter.entries} log entr(ies), ${auditAfter.heads} chain head row(s) ` +
          `${auditAfter.heads === 1 ? '(genesis restored)' : '(WRONG - expected exactly 1)'}.`
      );
      if (auditAfter.heads !== 1) {
        throw new Error(
          'audit_chain_head must contain exactly one genesis row after a reset. The ' +
            'application refuses to start without it - see [head-missing] in src/server.js.'
        );
      }
      console.log(
        'The chain restarts from empty on the next login. That is a NEW chain, not a\n' +
          'continuation - nothing that happened before this reset is recoverable from it.'
      );
    }

    const [[after]] = await connection.query(
      `SELECT (SELECT COUNT(*) FROM candidates) AS candidates,
              (SELECT COUNT(*) FROM resumes)    AS resumes`
    );
    console.log(`After:  ${after.candidates} candidates, ${after.resumes} resumes.`);
    console.log('\nClean slate ready.\n');
  } finally {
    await connection.end();
  }
}

main().catch((err) => {
  console.error('Reset failed:', err.message);
  process.exit(1);
});
