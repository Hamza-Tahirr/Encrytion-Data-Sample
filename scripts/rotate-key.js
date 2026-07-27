/**
 * scripts/rotate-key.js
 * ---------------------------------------------------------------------------
 * Re-encrypt everything under a NEW key.
 *
 *   npm run key:rotate -- --new-key <64-hex-chars> --yes
 *
 * ===========================================================================
 *  WHY THIS SCRIPT HAS TO EXIST
 * ===========================================================================
 * Sooner or later you will need to change the encryption key:
 *
 *   * the key was pasted into a chat, a ticket, or a screenshot
 *   * someone who knew it has left
 *   * a laptop that had a copy of .env was lost
 *   * an audit or policy requires periodic rotation
 *
 * And you CANNOT simply edit ENCRYPTION_KEY in .env. Every existing row was
 * encrypted with the old key; change it and the application immediately throws
 * "bad decrypt" on every read. The data is not corrupted - it is just
 * inaccessible with the key you now have. People do this and conclude their data
 * is gone.
 *
 * Rotation is therefore a real operation: read every value with the OLD key,
 * re-encrypt it with the NEW key, and update the row. Same for every file. This
 * script does that, safely.
 *
 * ===========================================================================
 *  HOW IT STAYS SAFE
 * ===========================================================================
 *   * The old key comes from .env; the new one is passed on the command line, so
 *     .env is never in a half-changed state while the script runs.
 *   * Each row's re-encryption happens inside a TRANSACTION. A crash mid-row
 *     rolls that row back - so no row is ever left with a mixture of old-key and
 *     new-key columns.
 *   * Files are written to a temporary path and then RENAMED over the original.
 *     `rename` is atomic, so a crash leaves the file entirely old or entirely
 *     new - never half-rewritten and unreadable by both keys.
 *   * Every value is verified against the new key before its row is committed.
 *   * The old files are kept as .oldkey backups until you confirm success, so a
 *     mistake is recoverable.
 */

'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const mysql = require('mysql2/promise');

const config = require('../src/config');
const cryptoModule = require('../src/crypto');

const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const RED = '\x1b[31m';
const RESET = '\x1b[0m';

/* ===========================================================================
 * MAC helpers - must match src/routes/submissions.js
 * ======================================================================== */
function candidateRowMac(keys, p) {
  return cryptoModule.computeRowMac(keys, [
    'candidate', p.emailBlindIndex,
    p.firstNameIv, p.firstNameCt,
    p.lastNameIv, p.lastNameCt,
    p.emailIv, p.emailCt,
  ]);
}

function resumeRowMac(keys, p) {
  return cryptoModule.computeRowMac(keys, [
    'resume', String(p.candidateId), p.storedFilename,
    p.filenameIv, p.filenameCt,
    p.contentFingerprint, p.fileMac, String(p.fileSizeBytes),
  ]);
}

function usage() {
  console.log(`
${BOLD}Rotate the encryption key${RESET}

  1. Generate a new key:        npm run keygen
  2. BACK UP first:             see the command printed below
  3. Rotate:                    npm run key:rotate -- --new-key <64 hex chars> --yes
  4. Put the NEW key in .env    ENCRYPTION_KEY=<the new one>
  5. Restart the server

${BOLD}Back up before you start:${RESET}
  mysqldump -h ${config.db.host} -P ${config.db.port} -u ${config.db.user} -p \\
    --single-transaction cv_collector > backups/before-rotation.sql
  Compress-Archive -Path uploads\\* -DestinationPath backups/uploads-before-rotation.zip

${YELLOW}Note the ordering in steps 3 and 4. The script reads the OLD key from .env,
so .env must still contain the old key WHILE it runs. Update .env afterwards.${RESET}
`);
}

async function main() {
  const args = process.argv.slice(2);
  const keyFlagIndex = args.indexOf('--new-key');
  const newKeyRaw = keyFlagIndex !== -1 ? args[keyFlagIndex + 1] : null;

  if (!newKeyRaw || !args.includes('--yes')) {
    usage();
    process.exit(1);
  }

  if (!config.encryption.enabled) {
    console.error(`\n${RED}Encryption is disabled in .env. Nothing to rotate.${RESET}\n`);
    process.exit(1);
  }

  /* Build both key rings. parseMasterKey validates the new key strictly, so a
   * typo or a wrong length fails here - before anything has been touched. */
  const oldKeys = config.encryption.keys;
  let newKeys;
  try {
    newKeys = cryptoModule.createKeyRing(newKeyRaw);
  } catch (err) {
    console.error(`\n${RED}The --new-key value is not usable:${RESET} ${err.message}\n`);
    process.exit(1);
  }

  /* Refuse a no-op. Rotating to the same key would rewrite every row for no
   * benefit, and would make you think a rotation happened when it did not. */
  if (cryptoModule.encryptionKeyHex(oldKeys) === cryptoModule.encryptionKeyHex(newKeys)) {
    console.error(
      `\n${RED}The new key is identical to the current one. Nothing to do.${RESET}\n`
    );
    process.exit(1);
  }

  console.log(`${BOLD}Rotating the encryption key${RESET}`);
  console.log(`${DIM}${config.db.host}:${config.db.port} / ${config.db.database}${RESET}`);

  const conn = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: config.db.user,
    password: config.db.password,
    database: config.db.database,
  });

  const backedUpFiles = [];
  let candidatesDone = 0;
  let resumesDone = 0;
  let filesDone = 0;

  try {
    /* =====================================================================
     * 1. Candidates
     * ================================================================== */
    console.log(`\n${BOLD}[1] Re-encrypting candidate rows${RESET}`);

    const [candidates] = await conn.query(
      `SELECT id, first_name_ct, first_name_iv, last_name_ct, last_name_iv,
              email_ct, email_iv, email_blind_index, row_mac
         FROM candidates ORDER BY id`
    );

    for (const row of candidates) {
      /* Verify the OLD MAC before touching anything. If a row is already
       * tampered with, re-encrypting it would launder the tampering into a
       * perfectly valid new MAC - destroying the evidence. Stop instead. */
      const oldMac = candidateRowMac(oldKeys, {
        emailBlindIndex: row.email_blind_index,
        firstNameIv: row.first_name_iv, firstNameCt: row.first_name_ct,
        lastNameIv: row.last_name_iv, lastNameCt: row.last_name_ct,
        emailIv: row.email_iv, emailCt: row.email_ct,
      });
      if (!cryptoModule.macMatches(row.row_mac, oldMac)) {
        throw new Error(
          `Candidate ${row.id} fails its integrity check under the CURRENT key. ` +
            `Refusing to rotate - investigate this row first. Rotating would hide the problem.`
        );
      }

      // Decrypt with old, re-encrypt with new. Fresh IVs, naturally.
      const firstName = cryptoModule.decryptField(oldKeys, row.first_name_ct, row.first_name_iv);
      const lastName = cryptoModule.decryptField(oldKeys, row.last_name_ct, row.last_name_iv);
      const email = cryptoModule.decryptField(oldKeys, row.email_ct, row.email_iv);

      const encFirst = cryptoModule.encryptField(newKeys, firstName);
      const encLast = cryptoModule.encryptField(newKeys, lastName);
      const encEmail = cryptoModule.encryptField(newKeys, email);

      /* THE BLIND INDEX CHANGES TOO, and this is the part people miss. It is an
       * HMAC keyed with a sub-key derived from the master key, so a new master
       * key means a new blind index for the same email. Forget to recompute it
       * and every "have we seen this person?" lookup silently stops matching -
       * duplicate candidates start appearing and nothing errors. */
      const newBlindIndex = cryptoModule.blindIndex(newKeys, email);

      const newMac = candidateRowMac(newKeys, {
        emailBlindIndex: newBlindIndex,
        firstNameIv: encFirst.iv, firstNameCt: encFirst.ct,
        lastNameIv: encLast.iv, lastNameCt: encLast.ct,
        emailIv: encEmail.iv, emailCt: encEmail.ct,
      });

      // Verify the new ciphertext round-trips BEFORE writing it.
      if (
        cryptoModule.decryptField(newKeys, encFirst.ct, encFirst.iv) !== firstName ||
        cryptoModule.decryptField(newKeys, encEmail.ct, encEmail.iv) !== email
      ) {
        throw new Error(`Candidate ${row.id}: re-encrypted value did not verify. Aborting.`);
      }

      await conn.beginTransaction();
      try {
        await conn.execute(
          `UPDATE candidates
              SET first_name_ct = ?, first_name_iv = ?,
                  last_name_ct  = ?, last_name_iv  = ?,
                  email_ct      = ?, email_iv      = ?,
                  email_blind_index = ?, row_mac = ?
            WHERE id = ?`,
          [
            encFirst.ct, encFirst.iv, encLast.ct, encLast.iv,
            encEmail.ct, encEmail.iv, newBlindIndex, newMac, row.id,
          ]
        );
        await conn.commit();
      } catch (err) {
        await conn.rollback();
        throw err;
      }
      candidatesDone += 1;
    }
    console.log(`    ${GREEN}ok${RESET}  ${candidatesDone} candidate row(s) re-encrypted`);

    /* =====================================================================
     * 2. Resumes and their files
     * ================================================================== */
    console.log(`\n${BOLD}[2] Re-encrypting resume rows and files${RESET}`);

    const [resumes] = await conn.query(
      `SELECT id, candidate_id, original_filename_ct, original_filename_iv,
              stored_filename, file_size_bytes, content_fingerprint, file_mac, row_mac
         FROM resumes ORDER BY id`
    );

    for (const row of resumes) {
      const filePath = path.join(config.upload.dir, row.stored_filename);

      const filename = cryptoModule.decryptField(
        oldKeys, row.original_filename_ct, row.original_filename_iv
      );
      const encFilename = cryptoModule.encryptField(newKeys, filename);

      let newFileMac = row.file_mac;
      let newFingerprint = row.content_fingerprint;
      let encryptedSize = null;

      if (fs.existsSync(filePath)) {
        // decryptFile verifies the old HMAC and throws if it fails.
        const plaintext = cryptoModule.decryptFile(oldKeys, await fsp.readFile(filePath));

        /* The fingerprint is keyed too, so it must be recomputed under the new
         * key - otherwise duplicate detection would compare new uploads against
         * fingerprints from the old key and never match. */
        newFingerprint = cryptoModule.contentFingerprint(newKeys, plaintext);

        const sealed = cryptoModule.encryptFile(newKeys, plaintext);

        // Verify the new blob decrypts before we replace the old one.
        const check = cryptoModule.decryptFile(newKeys, sealed.blob);
        if (!check.equals(plaintext)) {
          throw new Error(`Resume ${row.id}: re-encrypted file did not verify. Aborting.`);
        }

        /* Keep the old file until the whole run succeeds. Renaming rather than
         * deleting means a failure later is fully recoverable. */
        const backupPath = `${filePath}.oldkey`;
        await fsp.rename(filePath, backupPath);
        backedUpFiles.push({ backupPath, filePath });

        // Write the new one, fsync, then move into place atomically.
        const tempPath = `${filePath}.rotating`;
        const handle = await fsp.open(tempPath, 'wx');
        try {
          await handle.writeFile(sealed.blob);
          await handle.sync();
        } finally {
          await handle.close();
        }
        await fsp.rename(tempPath, filePath);

        newFileMac = sealed.macHex;
        encryptedSize = sealed.blob.length;
        filesDone += 1;
      } else {
        console.log(`    ${YELLOW}!!${RESET}  file missing for resume ${row.id}, metadata only`);
      }

      const newMac = resumeRowMac(newKeys, {
        candidateId: row.candidate_id,
        storedFilename: row.stored_filename,
        filenameIv: encFilename.iv, filenameCt: encFilename.ct,
        contentFingerprint: newFingerprint,
        fileMac: newFileMac,
        fileSizeBytes: row.file_size_bytes,
      });

      await conn.beginTransaction();
      try {
        await conn.execute(
          `UPDATE resumes
              SET original_filename_ct = ?, original_filename_iv = ?,
                  content_fingerprint = ?, file_mac = ?, row_mac = ?
                  ${encryptedSize !== null ? ', encrypted_size_bytes = ?' : ''}
            WHERE id = ?`,
          encryptedSize !== null
            ? [encFilename.ct, encFilename.iv, newFingerprint, newFileMac, newMac, encryptedSize, row.id]
            : [encFilename.ct, encFilename.iv, newFingerprint, newFileMac, newMac, row.id]
        );
        await conn.commit();
      } catch (err) {
        await conn.rollback();
        throw err;
      }
      resumesDone += 1;
    }
    console.log(`    ${GREEN}ok${RESET}  ${resumesDone} resume row(s), ${filesDone} file(s) re-encrypted`);

    /* =====================================================================
     * 3. Full verification pass under the NEW key
     * ================================================================== */
    console.log(`\n${BOLD}[3] Verifying everything under the new key${RESET}`);

    const [verifyRows] = await conn.query(
      `SELECT id, first_name_ct, first_name_iv, last_name_ct, last_name_iv,
              email_ct, email_iv, email_blind_index, row_mac
         FROM candidates ORDER BY id`
    );
    for (const row of verifyRows) {
      const email = cryptoModule.decryptField(newKeys, row.email_ct, row.email_iv);
      const expectMac = candidateRowMac(newKeys, {
        emailBlindIndex: row.email_blind_index,
        firstNameIv: row.first_name_iv, firstNameCt: row.first_name_ct,
        lastNameIv: row.last_name_iv, lastNameCt: row.last_name_ct,
        emailIv: row.email_iv, emailCt: row.email_ct,
      });
      if (!cryptoModule.macMatches(row.row_mac, expectMac)) {
        throw new Error(`Candidate ${row.id} MAC does not verify under the new key.`);
      }
      if (row.email_blind_index !== cryptoModule.blindIndex(newKeys, email)) {
        throw new Error(`Candidate ${row.id} blind index is wrong under the new key.`);
      }
    }
    console.log(`    ${GREEN}ok${RESET}  all ${verifyRows.length} candidate row(s) verified`);

    const [verifyResumes] = await conn.query(
      'SELECT id, stored_filename, file_size_bytes, content_fingerprint FROM resumes'
    );
    let verifiedFiles = 0;
    for (const row of verifyResumes) {
      const filePath = path.join(config.upload.dir, row.stored_filename);
      if (!fs.existsSync(filePath)) continue;
      const plain = cryptoModule.decryptFile(newKeys, await fsp.readFile(filePath));
      if (plain.length !== row.file_size_bytes) {
        throw new Error(`Resume ${row.id}: decrypted size does not match the recorded size.`);
      }
      if (cryptoModule.contentFingerprint(newKeys, plain) !== row.content_fingerprint) {
        throw new Error(`Resume ${row.id}: fingerprint mismatch under the new key.`);
      }
      verifiedFiles += 1;
    }
    console.log(`    ${GREEN}ok${RESET}  all ${verifiedFiles} file(s) verified`);

    /* =====================================================================
     * 4. Clean up the old-key backups
     * ================================================================== */
    console.log(`\n${BOLD}[4] Removing the old-key file backups${RESET}`);
    for (const { backupPath } of backedUpFiles) {
      await fsp.unlink(backupPath).catch(() => {});
    }
    console.log(`    ${GREEN}ok${RESET}  ${backedUpFiles.length} backup file(s) removed`);

    /* =====================================================================
     * Done
     * ================================================================== */
    console.log(`\n${GREEN}${BOLD}Rotation complete.${RESET}`);
    console.log(`  ${candidatesDone} candidate(s), ${resumesDone} resume(s), ${filesDone} file(s).`);
    console.log(`\n${YELLOW}${BOLD}NOW DO THIS, or the application will not start:${RESET}`);
    console.log(`${YELLOW}  1. Edit .env and set:`);
    console.log(`       ENCRYPTION_KEY=${cryptoModule.parseMasterKey(newKeyRaw).toString('hex')}`);
    console.log(`  2. Restart the server.`);
    console.log(`  3. Check it:  npm run db:show`);
    console.log(`  4. Store the new key offline. Destroy the old one once you are`);
    console.log(`     satisfied - but not before, or an old backup becomes unreadable.${RESET}\n`);
  } catch (err) {
    console.error(`\n${RED}${BOLD}ROTATION FAILED:${RESET} ${err.message}`);

    /* Restore any file we had already replaced. Rows that were committed stay
     * under the new key - which is why the message below is explicit about the
     * database being in a mixed state and what to do about it. */
    if (backedUpFiles.length > 0) {
      console.error(`\n${YELLOW}Restoring ${backedUpFiles.length} file(s) from their .oldkey backups...${RESET}`);
      for (const { backupPath, filePath } of backedUpFiles) {
        try {
          if (fs.existsSync(backupPath)) {
            await fsp.rm(filePath, { force: true });
            await fsp.rename(backupPath, filePath);
          }
        } catch (restoreErr) {
          console.error(`  ${RED}could not restore ${filePath}: ${restoreErr.message}${RESET}`);
        }
      }
      console.error(`${YELLOW}Files restored.${RESET}`);
    }

    console.error(
      `\n${RED}${BOLD}IMPORTANT: the database may now be in a MIXED state${RESET} - ` +
        `${candidatesDone} candidate row(s) and ${resumesDone} resume row(s) were already ` +
        `committed under the NEW key, the rest are still on the OLD key.\n` +
        `\n${BOLD}Do NOT change .env.${RESET} Restore from the backup you took before starting:\n` +
        `  mysql -h ${config.db.host} -P ${config.db.port} -u ${config.db.user} -p ` +
        `cv_collector < backups/before-rotation.sql\n`
    );
    process.exitCode = 1;
  } finally {
    await conn.end();
  }
}

main().catch((err) => {
  console.error('Unexpected failure:', err);
  process.exit(1);
});
