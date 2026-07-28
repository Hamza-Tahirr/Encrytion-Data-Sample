/**
 * scripts/migrate-encrypt.js
 * ---------------------------------------------------------------------------
 * Converts an EXISTING plaintext database to the encrypted schema, in place,
 * without losing any data.
 *
 *   npm run db:migrate-encrypt -- --yes
 *
 * This is the realistic case. A fresh install just runs db/01_schema.sql and is
 * encrypted from the first row. But if you already have live data - as you do -
 * you cannot drop and recreate. Every existing row has to be read, encrypted and
 * written back, and every file on disk has to be encrypted in place.
 *
 * ===========================================================================
 *  WHY THIS IS WRITTEN THE WAY IT IS
 * ===========================================================================
 *
 * MySQL DDL IS NOT TRANSACTIONAL. `ALTER TABLE` performs an implicit COMMIT.
 * You therefore CANNOT wrap "add columns, backfill, drop old columns" in one
 * transaction and roll back if step three fails - the first ALTER is already
 * permanent.
 *
 * So the script is built to be IDEMPOTENT instead: it inspects the current state
 * before every step and skips whatever is already done. If it dies halfway
 * through, you fix the cause and run it again; it picks up where it stopped.
 * That is the standard way to write a migration against a database whose DDL
 * cannot roll back.
 *
 * The ordering is also chosen so the database is never in an unrecoverable
 * state:
 *
 *   1. ADD the new columns as NULLable.       <- old columns untouched, app still works
 *   2. BACKFILL: encrypt each row's values.   <- both forms present, fully reversible
 *   3. VERIFY every row decrypts correctly.   <- the safety gate
 *   4. Only then DROP the plaintext columns.  <- the irreversible step, done last
 *
 * Step 3 is the important one. Deleting the plaintext before proving the
 * ciphertext is readable would be how you turn a migration into data loss.
 */

'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const mysql = require('mysql2/promise');

const config = require('../src/config');
const cryptoModule = require('../src/crypto');
const { loadAdminCredentials } = require('./lib/admin-db');

const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const RED = '\x1b[31m';
const RESET = '\x1b[0m';

const keys = config.encryption.keys;

let step = 0;
function announce(text) {
  step += 1;
  console.log(`\n${BOLD}[${step}] ${text}${RESET}`);
}
function ok(text) {
  console.log(`    ${GREEN}ok${RESET}  ${text}`);
}
function skip(text) {
  console.log(`    ${DIM}--  ${text} (already done)${RESET}`);
}
function warn(text) {
  console.log(`    ${YELLOW}!!${RESET}  ${text}`);
}

/* ===========================================================================
 * Schema inspection helpers
 *
 * Everything reads from information_schema rather than guessing. A migration
 * that assumes the current state instead of checking it is a migration that
 * eventually corrupts something.
 * ======================================================================== */

async function columnExists(conn, table, column) {
  const [rows] = await conn.execute(
    `SELECT 1 FROM information_schema.COLUMNS
      WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?`,
    [config.db.database, table, column]
  );
  return rows.length > 0;
}

async function indexExists(conn, table, indexName) {
  const [rows] = await conn.execute(
    `SELECT 1 FROM information_schema.STATISTICS
      WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND INDEX_NAME = ?
      LIMIT 1`,
    [config.db.database, table, indexName]
  );
  return rows.length > 0;
}

async function tableExists(conn, table) {
  const [rows] = await conn.execute(
    `SELECT 1 FROM information_schema.TABLES
      WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?`,
    [config.db.database, table]
  );
  return rows.length > 0;
}

/** Add a column only if it is not already there. */
async function addColumn(conn, table, column, definition) {
  if (await columnExists(conn, table, column)) {
    skip(`${table}.${column}`);
    return false;
  }
  // Column and table names cannot be passed as ? placeholders - MySQL only
  // accepts placeholders where a VALUE is expected. These names are hard-coded
  // constants in this file, never user input, so interpolating them is safe.
  await conn.query(`ALTER TABLE \`${table}\` ADD COLUMN \`${column}\` ${definition}`);
  ok(`added ${table}.${column}`);
  return true;
}

async function dropColumn(conn, table, column) {
  if (!(await columnExists(conn, table, column))) {
    skip(`drop ${table}.${column}`);
    return false;
  }
  await conn.query(`ALTER TABLE \`${table}\` DROP COLUMN \`${column}\``);
  ok(`dropped plaintext column ${table}.${column}`);
  return true;
}

/* ===========================================================================
 * MAC helpers - must match src/routes/submissions.js exactly.
 *
 * If these two ever disagree, every migrated row fails its integrity check on
 * the first read. Keeping them in one shared place would be better design; they
 * are duplicated here only so this script stays readable as a standalone piece.
 * ======================================================================== */

function candidateRowMac(row) {
  return cryptoModule.computeRowMac(keys, [
    'candidate',
    row.email_blind_index,
    row.first_name_iv,
    row.first_name_ct,
    row.last_name_iv,
    row.last_name_ct,
    row.email_iv,
    row.email_ct,
  ]);
}

function resumeRowMac(row) {
  return cryptoModule.computeRowMac(keys, [
    'resume',
    String(row.candidate_id),
    row.stored_filename,
    row.original_filename_iv,
    row.original_filename_ct,
    row.content_fingerprint,
    row.file_mac,
    String(row.file_size_bytes),
  ]);
}

/* ===========================================================================
 * MAIN
 * ======================================================================== */

async function main() {
  if (!process.argv.includes('--yes')) {
    console.log(`
${BOLD}Encrypt an existing plaintext database, in place.${RESET}

This rewrites every row in ${BOLD}candidates${RESET} and ${BOLD}resumes${RESET}, encrypts every file in
${BOLD}uploads/${RESET}, and then ${RED}permanently drops the plaintext columns${RESET}.

${RED}${BOLD}Take a backup first.${RESET} One command:

  mysqldump -h ${config.db.host} -P ${config.db.port} -u ${config.db.user} -p \\
    --single-transaction cv_collector > backup-before-encryption.sql

  Compress-Archive -Path uploads\\* -DestinationPath uploads-before-encryption.zip

Then run:

  npm run db:migrate-encrypt -- --yes
`);
    process.exit(1);
  }

  if (!config.encryption.enabled) {
    console.error(
      `\n${RED}ENCRYPTION_ENABLED is false in the app vault. Enable it first.${RESET}\n`
    );
    process.exit(1);
  }

  const admin = loadAdminCredentials({ purpose: 'Encryption migration' });
  console.log(`${BOLD}Migrating cv_collector to the encrypted schema${RESET}`);
  console.log(`${DIM}${config.db.host}:${config.db.port} as ${admin.user} (${admin.source})${RESET}`);

  const conn = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: admin.user,
    password: admin.password,
    database: config.db.database,
    // The migration moves whole file bodies around; give it room.
    maxAllowedPacket: 64 * 1024 * 1024,
  });

  try {
    if (!(await tableExists(conn, 'candidates'))) {
      console.error(
        `\n${RED}No 'candidates' table found. There is nothing to migrate.` +
          `\nFor a fresh install just run:  npm run db:setup${RESET}\n`
      );
      process.exit(1);
    }

    /* =====================================================================
     * 1. Add the new encrypted columns, NULLable for now.
     *
     * NULLable is essential: existing rows have no value for them yet, and
     * adding a NOT NULL column to a populated table either fails or silently
     * fills it with a junk default. We tighten them to NOT NULL in step 6,
     * once every row is populated.
     * ================================================================== */
    announce('Adding encrypted columns to `candidates`');
    await addColumn(conn, 'candidates', 'first_name_ct', 'VARBINARY(400) NULL');
    await addColumn(conn, 'candidates', 'first_name_iv', 'BINARY(16) NULL');
    await addColumn(conn, 'candidates', 'last_name_ct', 'VARBINARY(400) NULL');
    await addColumn(conn, 'candidates', 'last_name_iv', 'BINARY(16) NULL');
    await addColumn(conn, 'candidates', 'email_ct', 'VARBINARY(512) NULL');
    await addColumn(conn, 'candidates', 'email_iv', 'BINARY(16) NULL');
    await addColumn(
      conn, 'candidates', 'email_blind_index', 'CHAR(64) CHARACTER SET ascii NULL'
    );
    await addColumn(conn, 'candidates', 'row_mac', 'CHAR(64) CHARACTER SET ascii NULL');

    announce('Adding encrypted columns to `resumes`');
    await addColumn(conn, 'resumes', 'original_filename_ct', 'VARBINARY(1100) NULL');
    await addColumn(conn, 'resumes', 'original_filename_iv', 'BINARY(16) NULL');
    await addColumn(conn, 'resumes', 'encrypted_size_bytes', 'INT UNSIGNED NULL');
    await addColumn(
      conn, 'resumes', 'content_fingerprint', 'CHAR(64) CHARACTER SET ascii NULL'
    );
    await addColumn(conn, 'resumes', 'file_mac', 'CHAR(64) CHARACTER SET ascii NULL');
    await addColumn(conn, 'resumes', 'row_mac', 'CHAR(64) CHARACTER SET ascii NULL');

    /* =====================================================================
     * 2. Backfill candidates.
     * ================================================================== */
    announce('Encrypting existing candidate rows');

    const hasPlaintextNames = await columnExists(conn, 'candidates', 'first_name');
    if (!hasPlaintextNames) {
      skip('candidate backfill - plaintext columns are already gone');
    } else {
      const [candidates] = await conn.query(
        'SELECT id, first_name, last_name, email FROM candidates ORDER BY id'
      );
      if (candidates.length === 0) {
        ok('no candidate rows to encrypt');
      } else {
        let done = 0;
        for (const row of candidates) {
          const first = cryptoModule.encryptField(keys, row.first_name);
          const last = cryptoModule.encryptField(keys, row.last_name);
          const email = cryptoModule.encryptField(keys, row.email);
          const bi = cryptoModule.blindIndex(keys, row.email);

          const mac = candidateRowMac({
            email_blind_index: bi,
            first_name_iv: first.iv, first_name_ct: first.ct,
            last_name_iv: last.iv, last_name_ct: last.ct,
            email_iv: email.iv, email_ct: email.ct,
          });

          await conn.execute(
            `UPDATE candidates
                SET first_name_ct = ?, first_name_iv = ?,
                    last_name_ct  = ?, last_name_iv  = ?,
                    email_ct      = ?, email_iv      = ?,
                    email_blind_index = ?, row_mac = ?
              WHERE id = ?`,
            [first.ct, first.iv, last.ct, last.iv, email.ct, email.iv, bi, mac, row.id]
          );
          done += 1;
        }
        ok(`encrypted ${done} candidate row(s)`);
      }
    }

    /* =====================================================================
     * 3. Backfill resumes, and encrypt the files on disk.
     *
     * The file work is the risky part, so it is done carefully:
     *   - skip a file that is already encrypted (idempotent re-runs)
     *   - write to a temporary file, fsync, then rename over the original
     *
     * That last point matters. Writing directly over the original means a crash
     * mid-write leaves a half-encrypted file - unreadable by both the old and
     * the new code. `rename` on the same filesystem is ATOMIC: the file is
     * either entirely the old version or entirely the new one, never a mixture.
     * ================================================================== */
    announce('Encrypting resume rows and the files on disk');

    const hasPlaintextFilename = await columnExists(conn, 'resumes', 'original_filename');
    if (!hasPlaintextFilename) {
      skip('resume backfill - plaintext columns are already gone');
    } else {
      const [resumes] = await conn.query(
        `SELECT id, candidate_id, original_filename, stored_filename,
                file_size_bytes, sha256_hash
           FROM resumes ORDER BY id`
      );

      if (resumes.length === 0) {
        ok('no resume rows to encrypt');
      } else {
        let rowsDone = 0;
        let filesDone = 0;
        let filesMissing = 0;

        for (const row of resumes) {
          const filePath = path.join(config.upload.dir, row.stored_filename);

          let plaintextBytes = null;
          let fileMacHex = '';
          let encryptedSize = 0;

          if (!fs.existsSync(filePath)) {
            /* The row references a file that is not on disk. Do not abort the
             * whole migration for one broken row - encrypt the metadata we do
             * have, report it, and move on. Aborting would leave the rest of
             * the table half-migrated for no benefit. */
            warn(`file missing for resume ${row.id}: ${row.stored_filename}`);
            filesMissing += 1;
            // A fingerprint is required by the schema; derive a placeholder from
            // the stored name so the column can be NOT NULL. It will never
            // collide with a real file's fingerprint.
            fileMacHex = cryptoModule
              .contentFingerprint(keys, Buffer.from(`missing:${row.stored_filename}`))
              .slice(0, 64);
          } else {
            const existing = await fsp.readFile(filePath);

            if (cryptoModule.looksEncrypted(existing)) {
              /* Already encrypted by an earlier run. Decrypt to recompute the
               * fingerprint over the PLAINTEXT (the fingerprint must always be
               * of the original bytes, or duplicate detection breaks). */
              plaintextBytes = cryptoModule.decryptFile(keys, existing);
              encryptedSize = existing.length;
              fileMacHex = existing.subarray(existing.length - 32).toString('hex');
              filesDone += 1;
            } else {
              plaintextBytes = existing;
              const sealed = cryptoModule.encryptFile(keys, plaintextBytes);

              // Atomic replace - see the note above.
              const tempPath = `${filePath}.encrypting`;
              const handle = await fsp.open(tempPath, 'wx');
              try {
                await handle.writeFile(sealed.blob);
                await handle.sync();
              } finally {
                await handle.close();
              }
              await fsp.rename(tempPath, filePath);

              encryptedSize = sealed.blob.length;
              fileMacHex = sealed.macHex;
              filesDone += 1;
            }
          }

          const fingerprint = plaintextBytes
            ? cryptoModule.contentFingerprint(keys, plaintextBytes)
            : fileMacHex;

          const filenameEnc = cryptoModule.encryptField(keys, row.original_filename);

          const mac = resumeRowMac({
            candidate_id: row.candidate_id,
            stored_filename: row.stored_filename,
            original_filename_iv: filenameEnc.iv,
            original_filename_ct: filenameEnc.ct,
            content_fingerprint: fingerprint,
            file_mac: fileMacHex,
            file_size_bytes: row.file_size_bytes,
          });

          await conn.execute(
            `UPDATE resumes
                SET original_filename_ct = ?, original_filename_iv = ?,
                    encrypted_size_bytes = ?, content_fingerprint = ?,
                    file_mac = ?, row_mac = ?
              WHERE id = ?`,
            [
              filenameEnc.ct, filenameEnc.iv,
              encryptedSize || row.file_size_bytes,
              fingerprint, fileMacHex, mac, row.id,
            ]
          );
          rowsDone += 1;
        }

        ok(`encrypted ${rowsDone} resume row(s)`);
        ok(`encrypted ${filesDone} file(s) on disk`);
        if (filesMissing > 0) {
          warn(`${filesMissing} row(s) referenced a file that is not on disk`);
        }
      }
    }

    /* =====================================================================
     * 4. VERIFY before destroying anything.
     *
     * This is the gate. Every row must decrypt back to exactly the plaintext
     * still sitting in the old columns, and every MAC must verify. If a single
     * row fails, we stop and leave the plaintext in place.
     * ================================================================== */
    announce('Verifying every row decrypts back to its original value');

    if (!(await columnExists(conn, 'candidates', 'first_name'))) {
      skip('verification - plaintext already dropped in a previous run');
    } else {
      const [rows] = await conn.query(
        `SELECT id, first_name, last_name, email,
                first_name_ct, first_name_iv, last_name_ct, last_name_iv,
                email_ct, email_iv, email_blind_index, row_mac
           FROM candidates ORDER BY id`
      );

      const failures = [];
      for (const row of rows) {
        const first = cryptoModule.decryptField(keys, row.first_name_ct, row.first_name_iv);
        const last = cryptoModule.decryptField(keys, row.last_name_ct, row.last_name_iv);
        const email = cryptoModule.decryptField(keys, row.email_ct, row.email_iv);

        if (first !== row.first_name) failures.push(`candidate ${row.id}: first_name mismatch`);
        if (last !== row.last_name) failures.push(`candidate ${row.id}: last_name mismatch`);
        if (email !== row.email) failures.push(`candidate ${row.id}: email mismatch`);

        if (!cryptoModule.macMatches(row.row_mac, candidateRowMac(row))) {
          failures.push(`candidate ${row.id}: row_mac does not verify`);
        }
        if (row.email_blind_index !== cryptoModule.blindIndex(keys, row.email)) {
          failures.push(`candidate ${row.id}: blind index mismatch`);
        }
      }

      if (failures.length > 0) {
        console.error(`\n${RED}${BOLD}VERIFICATION FAILED - stopping here.${RESET}`);
        failures.slice(0, 20).forEach((f) => console.error(`  ${RED}${f}${RESET}`));
        console.error(
          `\n${YELLOW}The plaintext columns have NOT been dropped, so no data is lost.` +
            `\nInvestigate, then run the migration again.${RESET}\n`
        );
        process.exit(1);
      }
      ok(`all ${rows.length} candidate row(s) verified - decrypt correctly, MACs valid`);
    }

    // Same gate for the files: prove each one decrypts and its MAC holds.
    const [resumeRows] = await conn.query(
      'SELECT id, stored_filename, file_size_bytes FROM resumes ORDER BY id'
    );
    let verifiedFiles = 0;
    for (const row of resumeRows) {
      const filePath = path.join(config.upload.dir, row.stored_filename);
      if (!fs.existsSync(filePath)) continue;
      const blob = await fsp.readFile(filePath);
      // decryptFile verifies the HMAC internally and throws if it fails.
      const plain = cryptoModule.decryptFile(keys, blob);
      if (plain.length !== row.file_size_bytes) {
        console.error(
          `\n${RED}Resume ${row.id}: decrypted to ${plain.length} bytes but the row says ` +
            `${row.file_size_bytes}. Stopping.${RESET}\n`
        );
        process.exit(1);
      }
      verifiedFiles += 1;
    }
    ok(`all ${verifiedFiles} file(s) verified - decrypt to the original byte length`);

    /* =====================================================================
     * 5. Now, and only now, remove the plaintext.
     * ================================================================== */
    announce('Dropping the plaintext columns (irreversible)');

    // The old UNIQUE index on `email` must go before the column can be dropped.
    if (await indexExists(conn, 'candidates', 'uq_candidates_email')) {
      await conn.query('ALTER TABLE candidates DROP INDEX uq_candidates_email');
      ok('dropped old UNIQUE index on candidates.email');
    } else {
      skip('drop uq_candidates_email');
    }

    await dropColumn(conn, 'candidates', 'first_name');
    await dropColumn(conn, 'candidates', 'last_name');
    await dropColumn(conn, 'candidates', 'email');

    if (await indexExists(conn, 'resumes', 'idx_resumes_sha256')) {
      await conn.query('ALTER TABLE resumes DROP INDEX idx_resumes_sha256');
      ok('dropped old index on resumes.sha256_hash');
    } else {
      skip('drop idx_resumes_sha256');
    }
    await dropColumn(conn, 'resumes', 'original_filename');
    await dropColumn(conn, 'resumes', 'sha256_hash');

    /* =====================================================================
     * 6. Tighten the new columns and add the indexes.
     *
     * Every row is populated now, so NOT NULL can finally be applied. This is
     * the step that restores the database-level guarantee: from here on MySQL
     * itself refuses a row with a missing ciphertext or a missing MAC.
     * ================================================================== */
    announce('Applying NOT NULL and the new indexes');

    await conn.query(`
      ALTER TABLE candidates
        MODIFY first_name_ct     VARBINARY(400) NOT NULL,
        MODIFY first_name_iv     BINARY(16)     NOT NULL,
        MODIFY last_name_ct      VARBINARY(400) NOT NULL,
        MODIFY last_name_iv      BINARY(16)     NOT NULL,
        MODIFY email_ct          VARBINARY(512) NOT NULL,
        MODIFY email_iv          BINARY(16)     NOT NULL,
        MODIFY email_blind_index CHAR(64) CHARACTER SET ascii NOT NULL,
        MODIFY row_mac           CHAR(64) CHARACTER SET ascii NOT NULL
    `);
    ok('candidates columns are NOT NULL');

    if (!(await indexExists(conn, 'candidates', 'uq_candidates_email_blind_index'))) {
      await conn.query(
        'ALTER TABLE candidates ADD UNIQUE KEY uq_candidates_email_blind_index (email_blind_index)'
      );
      ok('added UNIQUE index on email_blind_index - duplicate people impossible again');
    } else {
      skip('uq_candidates_email_blind_index');
    }

    await conn.query(`
      ALTER TABLE resumes
        MODIFY original_filename_ct VARBINARY(1100) NOT NULL,
        MODIFY original_filename_iv BINARY(16)      NOT NULL,
        MODIFY encrypted_size_bytes INT UNSIGNED    NOT NULL,
        MODIFY content_fingerprint  CHAR(64) CHARACTER SET ascii NOT NULL,
        MODIFY file_mac             CHAR(64) CHARACTER SET ascii NOT NULL,
        MODIFY row_mac              CHAR(64) CHARACTER SET ascii NOT NULL
    `);
    ok('resumes columns are NOT NULL');

    if (!(await indexExists(conn, 'resumes', 'idx_resumes_fingerprint'))) {
      await conn.query(
        'ALTER TABLE resumes ADD KEY idx_resumes_fingerprint (candidate_id, content_fingerprint)'
      );
      ok('added composite index for the duplicate-file check');
    } else {
      skip('idx_resumes_fingerprint');
    }

    if (!(await indexExists(conn, 'resumes', 'idx_resumes_uploaded_at'))) {
      await conn.query('ALTER TABLE resumes ADD KEY idx_resumes_uploaded_at (uploaded_at)');
      ok('added index on uploaded_at');
    } else {
      skip('idx_resumes_uploaded_at');
    }

    /* =====================================================================
     * 7. Rebuild the view.
     *
     * A MySQL view stores the column list resolved at CREATE time. The old view
     * referenced first_name and email, which no longer exist - so it is now
     * broken and any SELECT from it errors. It must be recreated.
     *
     * A genuinely easy thing to forget: dropping a column does not warn you that
     * a view depended on it.
     * ================================================================== */
    announce('Rebuilding the v_candidate_submissions view');
    const schemaSql = await fsp.readFile(path.join(config.projectRoot, 'db', '01_schema.sql'), 'utf8');
    const viewStart = schemaSql.indexOf('CREATE OR REPLACE VIEW');
    const viewEnd = schemaSql.indexOf(';', schemaSql.indexOf('LIMIT 1'));
    if (viewStart === -1 || viewEnd === -1) {
      throw new Error('Could not locate the view definition inside db/01_schema.sql');
    }
    await conn.query(schemaSql.slice(viewStart, viewEnd + 1));
    ok('view recreated against the encrypted columns');

    /* =====================================================================
     * Done
     * ================================================================== */
    const [[counts]] = await conn.query(
      `SELECT (SELECT COUNT(*) FROM candidates) AS candidates,
              (SELECT COUNT(*) FROM resumes)    AS resumes`
    );

    console.log(`\n${GREEN}${BOLD}Migration complete.${RESET}`);
    console.log(`  ${counts.candidates} candidate(s), ${counts.resumes} resume(s) now encrypted.`);
    console.log(`\n${BOLD}Check it:${RESET}`);
    console.log(`  npm run db:show          decrypted, through the app`);
    console.log(`  npm run db:raw           what MySQL actually stores (ciphertext)`);
    console.log(`  npm run keygen -- --show  the key + SQL for decrypting in Workbench\n`);
  } finally {
    await conn.end();
  }
}

main().catch((err) => {
  console.error(`\n${RED}Migration failed:${RESET} ${err.message}`);
  console.error(
    `${YELLOW}The script is idempotent - fix the cause and run it again; it will resume.${RESET}\n`
  );
  console.error(err.stack);
  process.exit(1);
});
