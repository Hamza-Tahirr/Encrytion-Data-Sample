/**
 * scripts/reset-data.js
 * ---------------------------------------------------------------------------
 * Wipes every submission - all candidate rows, all resume rows, and every file
 * in uploads/ - so you can start testing from a clean slate.
 *
 *   node scripts/reset-data.js --yes
 *
 * The --yes flag is required. A destructive script that runs the moment you type
 * its name is a script that will eventually destroy something you wanted, so it
 * refuses to do anything without an explicit confirmation.
 *
 * NOTE: this deletes DATA, not the tables. The schema, indexes, foreign keys and
 * the view all survive, so there is no need to run db:setup afterwards.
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
